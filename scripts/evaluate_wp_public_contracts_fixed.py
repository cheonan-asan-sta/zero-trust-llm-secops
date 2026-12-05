"""Benchmark corroborated public WordPress reads using owned and publisher evidence."""

import argparse
import hashlib
import re
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit
from zipfile import ZipFile

from scripts.compare_wp_temporal_corrections import PARTITION_SHA
from scripts.evaluate_local_remote_holdout import fingerprint, read, write
from scripts.evaluate_wp_legacy_empty_statistics import CORE, holdout
from scripts.evaluate_wp_response_disclosure import labels, measured, publisher_digest, workbook

ASSET = re.compile(r"/(?:wp-includes/(?:css|js)/|wp-content/(?:plugins|themes)/[a-z0-9-]+/)"
                   r"[A-Za-z0-9_/.-]{1,235}\.(?:css|js)")
VER = re.compile(r"ver=[0-9]{1,8}(?:\.[0-9]{1,7}){0,4}")
WORD = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,39}(?: [A-Za-z][A-Za-z0-9_-]{0,39}){0,4}")
PAGE = re.compile(r"\s*(?:<!doctype html\b|<html\b)", re.IGNORECASE)


def wp_document(reply):
    return (isinstance(reply,str) and 500 <= len(reply) <= 32767 and PAGE.match(reply) is not None
            and ("wp-content/" in reply or "wp-includes/" in reply))


def usable_target(target):
    if not isinstance(target,str) or not 1 <= len(target) <= 768:
        return None
    if any(not 32 < ord(char) < 127 for char in target) or "#" in target:
        return None
    try:
        url=urlsplit(target)
    except ValueError:
        return None
    if url.scheme or url.netloc or not url.path.startswith("/") or "//" in url.path:
        return None
    if {"..","."} & set(url.path.split("/")):
        return None
    return url


def bare_root(target):
    return target=="/"


def simple_p(query):
    try:
        fields=parse_qsl(query,keep_blank_values=True,strict_parsing=True,errors="strict",max_num_fields=1)
    except (ValueError,UnicodeError):
        return False
    return bool(len(fields)==1 and fields[0][0]=="p" and WORD.fullmatch(fields[0][1]))


def local_support(owned_root, favicon_receipt, separate):
    root=read(owned_root)
    favicon=read(favicon_receipt)
    external=read(separate)
    if root["core_sha256"]!=CORE or favicon["core_sha256"]!=CORE:
        raise ValueError("unexpected publisher core version")
    cases=root["owned_cases"]
    roots=("home","word_post_id","phrase_post_id","hyphenated_post_id")
    return (all(cases[name]["same_body_as_home"] and cases[name]["status"]==200
                and cases[name]["wordpress_template"]=="home" for name in roots),
            favicon["checks"]["favicon_location_and_official_bytes_confirmed"]>=3
            and external["total"].get("favicon_302",0)>=3)


def manifests(directory, core, source_sha):
    if fingerprint(core)!=CORE:
        raise ValueError("incorrect publisher core archive")
    verified=defaultdict(dict)
    with ZipFile(core) as package:
        for obj in package.infolist():
            path="/"+obj.filename.removeprefix("wordpress/")
            if obj.filename.startswith("wordpress/") and ASSET.fullmatch(path) and not obj.is_dir():
                verified[path]["6.6.1"]={hashlib.sha256(package.read(obj)).hexdigest()}
    receipt=read(directory/"seal.json")
    if receipt["source_sha256"]!=source_sha:
        raise ValueError("published manifests reference different source data")
    for name,sha in receipt["manifest_pins"].items():
        item=directory/name
        if item.parent!=directory or fingerprint(item)!=sha:
            raise ValueError("publisher manifest mismatch")
        rel=read(item)
        version=rel["version"]
        for asset,meta in rel["files"].items():
            path=f"/wp-content/plugins/{rel['plugin']}/{asset}"
            if not ASSET.fullmatch(path) or {"..","."} & set(path.split("/")):
                continue
            values=meta.get("sha256")
            if isinstance(values,str):
                values=[values]
            if values and all(isinstance(value,str) and re.fullmatch("[0-9a-f]{64}",value) for value in values):
                verified[path][version]=set(values)
    return dict(verified)


def static_evidence(path, query, response, assets):
    known=assets.get(path)
    if not known or not ASSET.fullmatch(path):
        return None
    version=VER.fullmatch(query)
    if query and not version:
        return None
    exact=known.get(query.removeprefix("ver=")) if query else None
    if isinstance(response,str) and response:
        token=hashlib.sha256(response.encode("utf-8")).hexdigest()
        versions=exact if exact is not None else set().union(*known.values())
        return "published_asset_content" if token in versions else None
    if exact is not None:
        return "published_asset_exact_version"
    if version:
        return "published_asset_other_version"
    return "published_asset_no_version"


def capture(args):
    source_sha=publisher_digest(args.source)
    fixed,protected=holdout(args.partitions,args.previous,args.protected)
    root_ok,favicon_ok=local_support(args.owned_root,args.favicon,args.separate)
    sources=manifests(args.manifests,args.core,source_sha)
    old={i:before for i,_,before,_ in fixed}
    observed_home=defaultdict(Counter)
    candidates={}
    with workbook(args.source) as sheet:
        rows=sheet.iter_rows(values_only=True,max_col=25)
        header=next(rows)
        indices=[header.index(k) for k in ("request_host","request_line_method","request_line_url",
                                           "request_body","response_status","response_body")]
        for i,row in enumerate(rows,1):
            host,method,target,body,status,reply=(row[index] for index in indices)
            if method!="GET" or body not in (None,""):
                continue
            uri=usable_target(target)
            if uri is None or not isinstance(host,str) or not host:
                continue
            code=str(status)
            if root_ok and code=="200" and bare_root(target) and wp_document(reply):
                token=hashlib.sha256(reply.encode("utf-8")).hexdigest()
                observed_home[host][token]+=1
                if i in old and old[i] is True:
                    candidates[i]=("observed_public_root",host,token)
            if i not in old or old[i] is not True or i in protected:
                continue
            if (root_ok and code=="200" and uri.path=="/" and simple_p(uri.query) and wp_document(reply)):
                token=hashlib.sha256(reply.encode("utf-8")).hexdigest()
                candidates[i]=("plain_p_with_same_home_output",host,token)
            elif favicon_ok and target=="/favicon.ico" and code=="302" and reply in ("",None):
                candidates[i]=("standard_wordpress_favicon",None,None)
            elif code in {"200","304"}:
                kind=static_evidence(uri.path,uri.query,reply,sources)
                if kind:
                    candidates[i]=(kind,None,None)
    recognized={}
    for i,(kind,host,token) in candidates.items():
        if i in protected:
            continue
        if kind in {"observed_public_root","plain_p_with_same_home_output"} and observed_home[host][token]<2:
            continue
        recognized[i]=kind
    output=args.output
    output.mkdir(parents=True,exist_ok=False)
    write(output/"plan.json", {
        "source_sha256":source_sha,"partition_sha256":PARTITION_SHA,"baseline_sha256":fingerprint(args.previous),
        "runner_sha256":fingerprint(Path(__file__)), "root_receipt_sha256":fingerprint(args.owned_root),
        "favicon_receipt_sha256":fingerprint(args.favicon),"independent_favicon_sha256":fingerprint(args.separate),
        "publisher_manifest_sha256":fingerprint(args.manifests/"seal.json"),
        "protected_sha256":fingerprint(args.protected),"rule_reach":Counter(recognized.values()),
        "target_labels_opened":False,"provider_calls":0,"requests_replayed":0,
    })
    write(output/"candidates.json",[[i,old[i],kind] for i,kind in sorted(recognized.items())])
    write(output/"seal.json",{name:fingerprint(output/(name+".json")) for name in ("plan","candidates")})


def score(args):
    previous,protected=holdout(args.partitions,args.previous,args.protected)
    plan=read(args.output/"plan.json")
    seal=read(args.output/"seal.json")
    if (any(fingerprint(args.output/(key+".json"))!=sha for key,sha in seal.items())
        or publisher_digest(args.source)!=plan["source_sha256"] or plan["baseline_sha256"]!=fingerprint(args.previous)
        or plan["runner_sha256"]!=fingerprint(Path(__file__)) or plan["target_labels_opened"]):
        raise ValueError("public contract run does not match its fixed evidence")
    candidate=read(args.output/"candidates.json")
    truth=labels(args.source,{row[0] for row in previous})
    orig={i:old for i,_,old,_ in previous}
    details=defaultdict(Counter)
    for i,before,name in candidate:
        if i in protected or before is not True or orig[i] is not True:
            raise ValueError("protected or already accepted decision reached")
        details[name]["normal" if truth[i]=="normal" else "threat"]+=1
    candidates={i:name for i,_,name in candidate}
    report=measured((truth[i],old,False if i in candidates else old,group) for i,_,old,group in previous)
    write(args.output/"report.json", {"candidate_coverage":details,"all_candidates_comparison":report,
                                    "provider_calls":0,"requests_replayed":0})
    print(dict(details))


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    sub=cli.add_subparsers(dest="mode",required=True)
    for name in ("capture","score"):
        parser=sub.add_parser(name)
        for key in ("source","partitions","previous","protected","output"):
            parser.add_argument(key,type=Path)
        if name=="capture":
            for key in ("owned_root","favicon","separate","manifests","core"):
                parser.add_argument(key,type=Path)
    args=cli.parse_args()
    {"capture":capture,"score":score}[args.mode](args)
