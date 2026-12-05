#!/usr/bin/env python3
"""多源公开 IP 信誉线索只读体检采集脚本（仅使用 Python 标准库，v2.2）

用法:
  python ip_check.py <公网IPv4> [对比IPv4 ...]
  python ip_check.py --self-test                    # 运行离线自检（不联网）
  python ip_check.py --include-net-coffee <IP>      # 显式附加第三方 ip.net.coffee 聚合接口（默认跳过）
  python ip_check.py --with-experimental-dnsbl <IP> # 附加实验性 DoH DNSBL（默认关闭，不含 Spamhaus）
  python ip_check.py --include-http-ipapi <IP>      # 附加明文 HTTP ip-api.com（限个人非商业）
"""
import argparse
import datetime
import ipaddress
import json
import sys
import urllib.error
import urllib.request

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) IPReputationAudit/2.2"

# 实验性 DoH DNSBL（默认关闭）：
# - 已移除 2021 年退役的 cbl.abuseat.org
# - 已移除 zen.spamhaus.org（Spamhaus 官方禁公共解析器，请使用 https://check.spamhaus.org/ 人工查验）
EXPERIMENTAL_DNSBL_ZONES = [
    "b.barracudacentral.org",
    "bl.spamcop.net",
    "dnsbl.dronebl.org",
    "psbl.surriel.com",
    "dnsbl-1.uceprotect.net",
    "all.s5h.net",
]
# DroneBL 官方类别表（https://www.dronebl.org/classes）：1 为测试类不计入，255 为未分类威胁需保留
DRONEBL_LISTING_CODES = {
    f"127.0.0.{c}" for c in (2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 255)
}
EXPERIMENTAL_DNSBL_VALID_CODES = {
    "b.barracudacentral.org": {"127.0.0.2"},
    "bl.spamcop.net": {"127.0.0.2"},
    "dnsbl.dronebl.org": DRONEBL_LISTING_CODES,
    "psbl.surriel.com": {"127.0.0.2"},
    "dnsbl-1.uceprotect.net": {"127.0.0.2"},
    "all.s5h.net": {"127.0.0.2"},
}
# 兼容五大 RIR（ARIN/RIPE/APNIC/LACNIC/AFRINIC）的大小写字段，省略可能夹带维护者邮箱的历史 changed 字段
WHOIS_KEEP_KEYS_LOWER = {
    "netrange", "inetnum", "cidr", "netname",
    "organization", "orgname", "org", "org-name", "owner", "ownerid",
    "descr", "country",
    "regdate", "updated", "created", "last-modified",
    "orgabuseemail", "abuse-mailbox",
}

FAKE_IP_NET = ipaddress.IPv4Network("198.18.0.0/15")
LOOPBACK_NET = ipaddress.IPv4Network("127.0.0.0/8")
SPAMHAUS_LISTING_CODES = {
    "127.0.0.2": "SBL",
    "127.0.0.3": "CSS",
    "127.0.0.4": "XBL",
    "127.0.0.9": "DROP_SBL",
}
SPAMHAUS_PBL_CODES = {"127.0.0.10", "127.0.0.11"}
SPAMHAUS_ERROR_CODES = {
    "127.255.255.252": "typing_error_in_dnsbl_name",
    "127.255.255.254": "public_resolver_blocked",
    "127.255.255.255": "excessive_queries_rate_limited",
}


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_public_ipv4(raw: str):
    """校验是否为可联网查询的公网 IPv4 地址。"""
    try:
        addr = ipaddress.ip_address(raw.strip())
    except ValueError:
        return None, "invalid_ip_format"
    if isinstance(addr, ipaddress.IPv6Address):
        return None, "ipv6_not_supported_yet"
    if not addr.is_global or addr.is_multicast:
        # 拦截私网、回环、链路本地、组播、RFC 5737 文档保留段（如 203.0.113.0/24）等
        return None, "non_public_or_reserved_ipv4"
    return str(addr), None


def fetch_json(url: str, headers=None, timeout: int = 12):
    ts = utc_now()
    hdrs = {"User-Agent": UA, "Accept": "application/json, text/plain, */*"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read().decode("utf-8", errors="replace")
            ct = r.headers.get("Content-Type", "")
            try:
                return {"ok": True, "status": r.status, "content_type": ct, "checked_at_utc": ts, "data": json.loads(body)}
            except json.JSONDecodeError:
                return {
                    "ok": False,
                    "status": r.status,
                    "content_type": ct,
                    "checked_at_utc": ts,
                    "error": "invalid_json",
                    "raw_snippet": body[:200],
                }
    except urllib.error.HTTPError as e:
        ct = e.headers.get("Content-Type", "") if e.headers else ""
        err_body = ""
        err_json = None
        try:
            err_body = e.read().decode("utf-8", errors="replace")
            err_json = json.loads(err_body)
        except Exception:
            pass
        return {
            "ok": False,
            "status": e.code,
            "content_type": ct,
            "checked_at_utc": ts,
            "error": f"HTTP {e.code}",
            "error_body_json": err_json,
            "raw_snippet": err_body[:200],
        }
    except Exception as e:
        return {"ok": False, "status": None, "checked_at_utc": ts, "error": f"{type(e).__name__}: {e}"}


def classify_doh_ptr(resp: dict) -> dict:
    """将 Google DoH PTR 查询结果分类为明确状态，绝不把失败误判为无记录。"""
    ts = resp.get("checked_at_utc") or utc_now()
    if not resp.get("ok") or not isinstance(resp.get("data"), dict):
        return {"ok": False, "state": "query_failed", "status": resp.get("status"), "error": resp.get("error"), "checked_at_utc": ts}
    data = resp["data"]
    rcode = data.get("Status")
    if rcode is None:
        return {"ok": False, "state": "invalid_response", "rcode": None, "checked_at_utc": ts}
    if rcode == 2:
        return {"ok": False, "state": "servfail_unknown", "rcode": 2, "checked_at_utc": ts}
    if rcode == 5:
        return {"ok": False, "state": "refused_unknown", "rcode": 5, "checked_at_utc": ts}
    if rcode == 3:
        return {"ok": True, "state": "no_ptr", "rcode": 3, "ptrs": [], "checked_at_utc": ts}
    if rcode == 0:
        ptrs = [a.get("data") for a in (data.get("Answer") or []) if a.get("type") == 12 and a.get("data")]
        return {
            "ok": True,
            "state": "has_ptr" if ptrs else "no_ptr",
            "rcode": 0,
            "ptrs": ptrs,
            "checked_at_utc": ts,
        }
    return {"ok": False, "state": "unexpected_rcode", "rcode": rcode, "checked_at_utc": ts}


def classify_spamhaus_codes(a_records: list, ts: str) -> dict:
    """严格白名单校验 Spamhaus 返回码（供自有递归解析器/DQS 复核使用，拒收空列表与未定义码）。"""
    if not a_records:
        return {"ok": False, "state": "unknown_return_code", "answers": [], "checked_at_utc": ts}
    err_hits = [SPAMHAUS_ERROR_CODES[a] for a in a_records if a in SPAMHAUS_ERROR_CODES]
    if err_hits:
        return {"ok": False, "state": "channel_restricted_unknown", "answers": a_records, "reasons": err_hits, "checked_at_utc": ts}
    known_codes = set(SPAMHAUS_LISTING_CODES) | SPAMHAUS_PBL_CODES
    unknown_codes = [a for a in a_records if a not in known_codes]
    if unknown_codes:
        return {
            "ok": False,
            "state": "unknown_return_code",
            "answers": a_records,
            "unknown_codes": unknown_codes,
            "checked_at_utc": ts,
        }
    abuse_hits = [f"{a} ({SPAMHAUS_LISTING_CODES[a]})" for a in a_records if a in SPAMHAUS_LISTING_CODES]
    if abuse_hits:
        return {"ok": True, "state": "listed", "answers": a_records, "lists": abuse_hits, "checked_at_utc": ts}
    if set(a_records).issubset(SPAMHAUS_PBL_CODES):
        return {
            "ok": True,
            "state": "policy_only_pbl_normal_for_residential",
            "answers": a_records,
            "note": "spamhaus_pbl_mail_policy_do_not_downgrade_residential_ip",
            "checked_at_utc": ts,
        }
    return {"ok": False, "state": "unknown_return_code", "answers": a_records, "checked_at_utc": ts}


def classify_doh_dnsbl(zone: str, resp: dict) -> dict:
    """实验性 DoH DNSBL 状态机：公共解析器 NXDOMAIN 标为未核验，拦截异常/未定义返回码。"""
    ts = resp.get("checked_at_utc") or utc_now()
    if not resp.get("ok") or not isinstance(resp.get("data"), dict):
        return {"ok": False, "state": "query_failed_unknown", "error": resp.get("error"), "checked_at_utc": ts}
    data = resp["data"]
    rcode = data.get("Status")
    if rcode is None:
        return {"ok": False, "state": "invalid_response_unknown", "rcode": None, "checked_at_utc": ts}
    if rcode == 2:
        return {"ok": False, "state": "servfail_unknown", "rcode": 2, "checked_at_utc": ts}
    if rcode == 5:
        return {"ok": False, "state": "refused_unknown", "rcode": 5, "checked_at_utc": ts}

    a_records = [a.get("data") for a in (data.get("Answer") or []) if a.get("type") == 1 and a.get("data")]
    if rcode == 3 and not a_records:
        return {
            "ok": True,
            "state": "public_resolver_unverified",
            "rcode": 3,
            "note": "public_doh_nxdomain_may_be_false_negative_verify_on_official_web_lookup",
            "checked_at_utc": ts,
        }
    if rcode == 0 and not a_records:
        return {"ok": True, "state": "noerror_empty_unknown", "rcode": 0, "note": "empty_answer_verify_officially", "checked_at_utc": ts}

    if a_records:
        invalid_addrs = []
        for addr_s in a_records:
            try:
                ip_obj = ipaddress.IPv4Address(addr_s)
            except ValueError:
                invalid_addrs.append(addr_s)
                continue
            if ip_obj in FAKE_IP_NET or ip_obj not in LOOPBACK_NET:
                invalid_addrs.append(addr_s)
        if invalid_addrs:
            return {
                "ok": False,
                "state": "anomalous_response_unknown",
                "answers": a_records,
                "note": "non_loopback_or_fake_ip_detected",
                "checked_at_utc": ts,
            }
        if zone == "zen.spamhaus.org":
            return classify_spamhaus_codes(a_records, ts)
        valid_codes = EXPERIMENTAL_DNSBL_VALID_CODES.get(zone)
        unknown_codes = [a for a in a_records if not valid_codes or a not in valid_codes]
        if unknown_codes:
            return {
                "ok": False,
                "state": "unrecognized_return_code_verify_officially",
                "answers": a_records,
                "unknown_codes": unknown_codes,
                "note": "meaning_unverified_check_official_web_lookup_do_not_use_for_rating",
                "checked_at_utc": ts,
            }
        return {"ok": True, "state": "listed_via_public_doh", "answers": a_records, "checked_at_utc": ts}

    return {"ok": False, "state": "unexpected_rcode_unknown", "rcode": rcode, "checked_at_utc": ts}


def summarize_ripe_routing(resp: dict) -> dict:
    """保留失败状态，绝不把 HTTP 503 等错误静默吞成空列表 []。"""
    ts = resp.get("checked_at_utc") or utc_now()
    if not resp.get("ok") or not isinstance(resp.get("data"), dict):
        return {"ok": False, "state": "query_failed", "status": resp.get("status"), "error": resp.get("error"), "checked_at_utc": ts}
    by_origin = ((resp["data"].get("data") or {}).get("by_origin"))
    if not isinstance(by_origin, list):
        return {"ok": False, "state": "invalid_payload", "status": resp.get("status"), "checked_at_utc": ts}
    items = []
    for o in by_origin:
        for p in o.get("prefixes", []):
            tl = p.get("timelines", [])
            if tl:
                items.append({
                    "origin_asn": o.get("origin"),
                    "prefix": p.get("prefix"),
                    "segments": len(tl),
                    "first_seen": tl[0].get("starttime"),
                    "last_seen": tl[-1].get("endtime"),
                })
    return {"ok": True, "state": "ok", "status": resp.get("status"), "records": items, "checked_at_utc": ts}


def summarize_ripe_whois(resp: dict) -> dict:
    ts = resp.get("checked_at_utc") or utc_now()
    if not resp.get("ok") or not isinstance(resp.get("data"), dict):
        return {"ok": False, "state": "query_failed", "status": resp.get("status"), "error": resp.get("error"), "checked_at_utc": ts}
    inner = resp["data"].get("data")
    records = (inner.get("records") if isinstance(inner, dict) else None) or []
    if not isinstance(records, list):
        return {"ok": False, "state": "invalid_payload", "status": resp.get("status"), "checked_at_utc": ts}
    extracted = {}
    for group in records:
        if not isinstance(group, list):
            continue
        for item in group:
            if not isinstance(item, dict):
                continue
            k, v = item.get("key"), item.get("value")
            if isinstance(k, str) and k.lower() in WHOIS_KEEP_KEYS_LOWER and v:
                extracted.setdefault(k, [])
                if v not in extracted[k]:
                    extracted[k].append(v)
    return {"ok": True, "state": "ok", "status": resp.get("status"), "summary": extracted, "checked_at_utc": ts}


def summarize_ip_net_coffee(target_ip: str, resp: dict) -> dict:
    ts = resp.get("checked_at_utc") or utc_now()
    if not resp.get("ok") or not isinstance(resp.get("data"), dict):
        return {"ok": False, "state": "unavailable", "status": resp.get("status"), "error": resp.get("error"), "checked_at_utc": ts}
    d = resp["data"]
    returned_ip = d.get("ip")
    if not isinstance(returned_ip, str):
        return {"ok": False, "state": "incomplete_payload_unknown", "target_ip": target_ip, "checked_at_utc": ts}
    try:
        ipaddress.ip_address(returned_ip.strip())
    except ValueError:
        return {"ok": False, "state": "incomplete_payload_unknown", "target_ip": target_ip, "returned_ip": returned_ip, "checked_at_utc": ts}
    matched = (returned_ip.strip() == target_ip)
    return {
        "ok": True,
        "state": "exact_ip_match" if matched else "mismatch_cidr_cache_representative_do_not_score_target",
        "target_ip": target_ip,
        "returned_ip": returned_ip.strip(),
        "cidr": d.get("cidr"),
        "trust_score": d.get("trust_score"),
        "is_abuser": d.get("is_abuser"),
        "abuser_score": d.get("abuser_score"),
        "is_datacenter": d.get("is_datacenter"),
        "rpki_status": d.get("rpki_status"),
        "checked_at_utc": ts,
    }


def summarize_greynoise(target_ip: str, resp: dict) -> dict:
    """区分官方无记录 404 JSON、普通 HTML 404 报错，以及缺字段的空 200 响应。"""
    ts = resp.get("checked_at_utc") or utc_now()
    if resp.get("status") == 404:
        err_json = resp.get("error_body_json")
        if (
            isinstance(err_json, dict)
            and err_json.get("ip") == target_ip
            and err_json.get("noise") is False
            and err_json.get("riot") is False
            and isinstance(err_json.get("message"), str)
        ):
            return {"ok": True, "state": "not_observed_in_greynoise", "status": 404, "message": err_json["message"], "checked_at_utc": ts}
        return {"ok": False, "state": "unverified_404_unknown", "status": 404, "error": "unexpected_404_body", "checked_at_utc": ts}
    if not resp.get("ok") or not isinstance(resp.get("data"), dict):
        return {"ok": False, "state": "query_failed", "status": resp.get("status"), "error": resp.get("error"), "checked_at_utc": ts}
    d = resp["data"]
    if d.get("ip") != target_ip or not isinstance(d.get("noise"), bool) or not isinstance(d.get("riot"), bool):
        return {"ok": False, "state": "incomplete_payload_unknown", "status": resp.get("status"), "checked_at_utc": ts}
    return {
        "ok": True,
        "state": "observed",
        "status": 200,
        "noise": d["noise"],
        "riot": d["riot"],
        "classification": d.get("classification"),
        "last_seen": d.get("last_seen"),
        "checked_at_utc": ts,
    }


def summarize_shodan(target_ip: str, resp: dict) -> dict:
    """区分官方无记录 404 JSON、普通 HTML 404 报错，以及缺字段的空 200 响应。"""
    ts = resp.get("checked_at_utc") or utc_now()
    if resp.get("status") == 404:
        err_json = resp.get("error_body_json")
        if (
            isinstance(err_json, dict)
            and isinstance(err_json.get("detail"), str)
            and "no information available" in err_json["detail"].lower()
        ):
            return {"ok": True, "state": "no_record_in_internetdb", "status": 404, "note": "non_commercial_weekly_snapshot", "checked_at_utc": ts}
        return {"ok": False, "state": "unverified_404_unknown", "status": 404, "error": "unexpected_404_body", "checked_at_utc": ts}
    if not resp.get("ok") or not isinstance(resp.get("data"), dict):
        return {"ok": False, "state": "query_failed", "status": resp.get("status"), "error": resp.get("error"), "checked_at_utc": ts}
    d = resp["data"]
    required_lists = ("ports", "tags", "hostnames", "vulns")
    if d.get("ip") != target_ip or not all(isinstance(d.get(k), list) for k in required_lists):
        return {"ok": False, "state": "incomplete_payload_unknown", "status": resp.get("status"), "checked_at_utc": ts}
    return {
        "ok": True,
        "state": "observed",
        "status": 200,
        "ports": d["ports"],
        "tags": d["tags"],
        "hostnames": d["hostnames"],
        "vulns": d["vulns"],
        "note": "non_commercial_weekly_snapshot",
        "checked_at_utc": ts,
    }


def inspect_ip(
    ip: str,
    include_net_coffee: bool = False,
    with_experimental_dnsbl: bool = False,
    include_http_ipapi: bool = False,
    fetcher=fetch_json,
) -> dict:
    rev = ".".join(reversed(ip.split(".")))
    ptr_resp = fetcher(f"https://dns.google/resolve?name={rev}.in-addr.arpa&type=PTR")

    otx_raw = fetcher(f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general")
    if otx_raw.get("ok") and isinstance(otx_raw.get("data"), dict):
        od = otx_raw["data"]
        otx = {
            "ok": True,
            "state": "ok",
            "status": 200,
            "reputation": od.get("reputation"),
            "pulse_count": (od.get("pulse_info") or {}).get("count"),
            "asn": od.get("asn"),
            "checked_at_utc": otx_raw.get("checked_at_utc"),
        }
    else:
        otx = {
            "ok": False,
            "state": "query_failed",
            "status": otx_raw.get("status"),
            "error": otx_raw.get("error"),
            "checked_at_utc": otx_raw.get("checked_at_utc"),
        }

    ipapi_raw = fetcher(f"https://api.ipapi.is/?q={ip}")
    if ipapi_raw.get("ok"):
        ipapi_raw["note"] = "anonymous_free_tier_omits_risk_fields"

    result = {
        "ip": ip,
        "checked_at_utc": utc_now(),
        "manual_verification_required": {
            "spamhaus_official": "https://check.spamhaus.org/",
            "scamalytics_web_tos_no_scraping": f"https://scamalytics.com/ip/{ip}",
            "abuseipdb": f"https://www.abuseipdb.com/check/{ip}",
            "spur": f"https://spur.us/context/{ip}",
            "ipqualityscore": "https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test",
        },
        "ptr_doh": classify_doh_ptr(ptr_resp),
        "stopforumspam": fetcher(f"https://api.stopforumspam.org/api?ip={ip}&json"),
        "alienvault_otx": otx,
        "greynoise_community": summarize_greynoise(ip, fetcher(f"https://api.greynoise.io/v3/community/{ip}")),
        "proxycheck_v2": fetcher(f"https://proxycheck.io/v2/{ip}?vpn=1&asn=1&risk=1&port=1&seen=1"),
        "ipquery": fetcher(f"https://api.ipquery.io/{ip}"),
        "ipinfo": fetcher(f"https://ipinfo.io/{ip}/json"),
        "ipapi_is": ipapi_raw,
        "shodan_internetdb": summarize_shodan(ip, fetcher(f"https://internetdb.shodan.io/{ip}")),
        "ripe_network": fetcher(f"https://stat.ripe.net/data/network-info/data.json?resource={ip}"),
        "ripe_whois": summarize_ripe_whois(fetcher(f"https://stat.ripe.net/data/whois/data.json?resource={ip}")),
        "ripe_routing_since_2024": summarize_ripe_routing(
            fetcher(f"https://stat.ripe.net/data/routing-history/data.json?resource={ip}&starttime=2024-01-01T00:00:00")
        ),
    }

    if include_net_coffee:
        result["ip_net_coffee_optional"] = summarize_ip_net_coffee(
            ip,
            fetcher(
                f"https://ip.net.coffee/api/iprisk/{ip}",
                headers={"Referer": "https://ip.net.coffee/claude/"},
            ),
        )
    if with_experimental_dnsbl:
        result["experimental_dnsbl_doh"] = {
            z: classify_doh_dnsbl(z, fetcher(f"https://dns.google/resolve?name={rev}.{z}&type=A"))
            for z in EXPERIMENTAL_DNSBL_ZONES
        }
    if include_http_ipapi:
        r = fetcher(f"http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,isp,org,as,asname,reverse,mobile,proxy,hosting,query")
        r["note"] = "plaintext_http_personal_non_commercial_only"
        result["ip_api_com_optional_http"] = r

    return result


def run_self_test():
    """离线单元测试：动态计数，验证所有正常分支、空答复、HTML 404、未定义码与默认请求清单。"""
    passed = 0

    def check(cond: bool, msg: str):
        nonlocal passed
        if not cond:
            raise AssertionError(msg)
        passed += 1

    # 1. 输入校验
    check(validate_public_ipv4("not-an-ip")[1] == "invalid_ip_format", "invalid format")
    check(validate_public_ipv4("192.168.1.1")[1] == "non_public_or_reserved_ipv4", "private ipv4")
    check(validate_public_ipv4("203.0.113.10")[1] == "non_public_or_reserved_ipv4", "rfc5737")
    check(validate_public_ipv4("224.0.0.1")[1] == "non_public_or_reserved_ipv4", "multicast")
    check(validate_public_ipv4("2001:db8::1")[1] == "ipv6_not_supported_yet", "ipv6")
    check(validate_public_ipv4("1.1.1.1") == ("1.1.1.1", None), "valid public ipv4")

    # 2. DoH DNSBL 与 Spamhaus 返回码白名单
    check("zen.spamhaus.org" not in EXPERIMENTAL_DNSBL_ZONES, "spamhaus excluded from experimental doh")
    check(classify_doh_dnsbl("bl.spamcop.net", {"ok": True, "data": {"Status": 2}})["state"] == "servfail_unknown", "servfail")
    check(classify_doh_dnsbl("bl.spamcop.net", {"ok": True, "data": {"Status": 5}})["state"] == "refused_unknown", "refused")
    check(classify_doh_dnsbl("bl.spamcop.net", {"ok": True, "data": {"Status": 0}})["state"] == "noerror_empty_unknown", "noerror empty")
    check(classify_doh_dnsbl("bl.spamcop.net", {"ok": True, "data": {}})["state"] == "invalid_response_unknown", "missing status")
    check(classify_doh_dnsbl("bl.spamcop.net", {"ok": True, "data": {"Status": 3}})["state"] == "public_resolver_unverified", "public doh nxdomain unverified")
    check(classify_doh_dnsbl("bl.spamcop.net", {"ok": True, "data": {"Status": 0, "Answer": [{"type": 1, "data": "198.18.1.15"}]}})["state"] == "anomalous_response_unknown", "fake ip")
    check(classify_doh_dnsbl("zen.spamhaus.org", {"ok": True, "data": {"Status": 0, "Answer": [{"type": 1, "data": "127.255.255.254"}]}})["state"] == "channel_restricted_unknown", "spamhaus blocked")
    check(classify_doh_dnsbl("zen.spamhaus.org", {"ok": True, "data": {"Status": 0, "Answer": [{"type": 1, "data": "127.0.0.10"}]}})["state"] == "policy_only_pbl_normal_for_residential", "spamhaus pbl")
    check(classify_doh_dnsbl("zen.spamhaus.org", {"ok": True, "data": {"Status": 0, "Answer": [{"type": 1, "data": "127.0.0.2"}]}})["state"] == "listed", "spamhaus sbl listed")
    check(classify_doh_dnsbl("zen.spamhaus.org", {"ok": True, "data": {"Status": 0, "Answer": [{"type": 1, "data": "127.42.42.42"}]}})["state"] == "unknown_return_code", "spamhaus undefined code rejected")
    check(classify_spamhaus_codes([], "2026-12-04T00:00:00Z")["state"] == "unknown_return_code", "spamhaus empty list rejected")
    check(classify_doh_dnsbl("b.barracudacentral.org", {"ok": True, "data": {"Status": 0, "Answer": [{"type": 1, "data": "127.0.0.2"}]}})["state"] == "listed_via_public_doh", "barracuda valid 127.0.0.2")
    check(classify_doh_dnsbl("b.barracudacentral.org", {"ok": True, "data": {"Status": 0, "Answer": [{"type": 1, "data": "127.255.255.254"}]}})["state"] == "unrecognized_return_code_verify_officially", "barracuda unrecognized 127.255.255.254")
    check(classify_doh_dnsbl("dnsbl.dronebl.org", {"ok": True, "data": {"Status": 0, "Answer": [{"type": 1, "data": "127.0.0.1"}]}})["state"] == "unrecognized_return_code_verify_officially", "dronebl test class 1 rejected")
    check(classify_doh_dnsbl("dnsbl.dronebl.org", {"ok": True, "data": {"Status": 0, "Answer": [{"type": 1, "data": "127.0.0.255"}]}})["state"] == "listed_via_public_doh", "dronebl uncategorized threat 255 preserved")

    # 3. PTR、RIPE 路由失败保留与跨区域 WHOIS 字段提取（ARIN / APNIC / LACNIC）
    check(classify_doh_ptr({"ok": True, "data": {"Status": 2}})["state"] == "servfail_unknown", "ptr servfail")
    check(classify_doh_ptr({"ok": True, "data": {"Status": 3}})["state"] == "no_ptr", "ptr nxdomain")
    check(classify_doh_ptr({"ok": True, "data": {"Status": 0, "Answer": [{"type": 12, "data": "host.example.net."}]}})["state"] == "has_ptr", "ptr ok")
    check(summarize_ripe_routing({"ok": False, "status": 503, "error": "HTTP 503"})["ok"] is False, "ripe 503 preserved")

    arin_w = summarize_ripe_whois({"ok": True, "status": 200, "data": {"data": {"records": [[
        {"key": "NetRange", "value": "198.51.100.0 - 198.51.100.255"},
        {"key": "OrgName", "value": "Example ISP"},
        {"key": "RegDate", "value": "2012-03-01"},
        {"key": "Updated", "value": "2024-06-01"},
        {"key": "OrgAbuseEmail", "value": "abuse@example.net"},
    ]]}}})["summary"]
    check({"NetRange", "OrgName", "RegDate", "Updated", "OrgAbuseEmail"}.issubset(arin_w.keys()), "arin whois keys preserved")

    apnic_w = summarize_ripe_whois({"ok": True, "status": 200, "data": {"data": {"records": [[
        None,
        {"key": "inetnum", "value": "203.0.113.0 - 203.0.113.255"},
        {"key": "netname", "value": "EXAMPLE-JP"},
        {"key": "descr", "value": "Example Broadband"},
        {"key": "country", "value": "JP"},
        {"key": "org", "value": "ORG-EX1-AP"},
        {"key": "org-name", "value": "Example Telecom Corp."},
        {"key": "abuse-mailbox", "value": "abuse@example.jp"},
        {"key": "created", "value": "2018-01-01T00:00:00Z"},
        {"key": "last-modified", "value": "2024-05-01T00:00:00Z"},
        {"key": "changed", "value": "person@example.jp 20200101"},
    ]]}}})["summary"]
    check(
        {"inetnum", "netname", "descr", "country", "org", "org-name", "abuse-mailbox", "created", "last-modified"}.issubset(apnic_w.keys())
        and "changed" not in apnic_w,
        "apnic/ripe lowercase keys preserved and changed omitted",
    )

    lacnic_w = summarize_ripe_whois({"ok": True, "status": 200, "data": {"data": {"records": [[
        {"key": "inetnum", "value": "192.0.2.0/24"},
        {"key": "owner", "value": "Example Latam Telecom"},
        {"key": "ownerid", "value": "BR-EXLT-LACNIC"},
        {"key": "country", "value": "BR"},
        {"key": "created", "value": "20150101"},
    ]]}}})["summary"]
    check({"inetnum", "owner", "ownerid", "country", "created"}.issubset(lacnic_w.keys()), "lacnic whois keys preserved")

    # 4. Shodan / GreyNoise / Net.Coffee 空对象 {}、普通 HTML 404 与有效答复鉴别
    check(summarize_shodan("203.0.113.10", {"ok": True, "status": 200, "data": {}})["state"] == "incomplete_payload_unknown", "shodan empty 200")
    check(summarize_shodan("203.0.113.10", {"ok": False, "status": 404, "error_body_json": None, "raw_snippet": "<html>404</html>"})["state"] == "unverified_404_unknown", "shodan html 404")
    check(summarize_shodan("203.0.113.10", {"ok": False, "status": 404, "error_body_json": {"detail": "No information available"}})["state"] == "no_record_in_internetdb", "shodan valid 404")
    check(summarize_shodan("203.0.113.10", {"ok": True, "status": 200, "data": {"ip": "203.0.113.10", "ports": [443], "tags": [], "hostnames": [], "vulns": []}})["state"] == "observed", "shodan valid 200")

    check(summarize_greynoise("203.0.113.10", {"ok": True, "status": 200, "data": {}})["state"] == "incomplete_payload_unknown", "greynoise empty 200")
    check(summarize_greynoise("203.0.113.10", {"ok": False, "status": 404, "error_body_json": None, "raw_snippet": "<html>Not Found</html>"})["state"] == "unverified_404_unknown", "greynoise html 404")
    check(summarize_greynoise("203.0.113.10", {"ok": False, "status": 404, "error_body_json": {"ip": "203.0.113.10", "noise": False, "riot": False, "message": "IP not observed scanning the internet."}})["state"] == "not_observed_in_greynoise", "greynoise valid 404")
    check(summarize_greynoise("203.0.113.10", {"ok": True, "status": 200, "data": {"ip": "203.0.113.10", "noise": True, "riot": False, "classification": "malicious"}})["state"] == "observed", "greynoise valid 200")

    check(summarize_ip_net_coffee("203.0.113.10", {"ok": True, "data": {}})["state"] == "incomplete_payload_unknown", "net.coffee empty 200")
    check(summarize_ip_net_coffee("203.0.113.10", {"ok": True, "data": {"ip": "203.0.113.69", "cidr": "203.0.113.0/24"}})["state"] == "mismatch_cidr_cache_representative_do_not_score_target", "net.coffee mismatch")
    check(summarize_ip_net_coffee("203.0.113.10", {"ok": True, "data": {"ip": "203.0.113.10", "cidr": "203.0.113.0/24"}})["state"] == "exact_ip_match", "net.coffee match")

    # 5. 默认请求清单校验：默认 0 次发往 ip.net.coffee，开启 --include-net-coffee 后 1 次
    seen_default = []
    inspect_ip("1.1.1.1", fetcher=lambda u, **kw: (seen_default.append(u), {"ok": False, "status": 503, "error": "stub", "checked_at_utc": "2026-12-04T00:00:00Z"})[1])
    check(len(seen_default) == 12, f"default requests count expected 12, got {len(seen_default)}")
    check(sum("ip.net.coffee" in u for u in seen_default) == 0, "default mode must make 0 requests to ip.net.coffee")

    seen_with_nc = []
    inspect_ip("1.1.1.1", include_net_coffee=True, fetcher=lambda u, **kw: (seen_with_nc.append(u), {"ok": False, "status": 503, "error": "stub", "checked_at_utc": "2026-12-04T00:00:00Z"})[1])
    check(len(seen_with_nc) == 13, f"with_net_coffee requests count expected 13, got {len(seen_with_nc)}")
    check(sum("ip.net.coffee" in u for u in seen_with_nc) == 1, "include_net_coffee must make exactly 1 request to ip.net.coffee")

    print(f"SELF_TEST_PASSED: all {passed} assertions succeeded.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="多源公开 IP 信誉线索只读体检采集脚本 (v2.2)")
    parser.add_argument("ips", nargs="*", help="待查询的公网 IPv4 地址（支持多个横向对比）")
    parser.add_argument("--self-test", action="store_true", help="运行离线单元测试（不发起联网请求）")
    parser.add_argument("--include-net-coffee", action="store_true", help="显式附加第三方 ip.net.coffee 聚合接口（默认跳过）")
    parser.add_argument("--with-experimental-dnsbl", action="store_true", help="附加实验性 DoH DNSBL 查询（默认关闭，不含 Spamhaus）")
    parser.add_argument("--include-http-ipapi", action="store_true", help="附加明文 HTTP ip-api.com 查询（限个人非商业）")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        sys.exit(0)

    if not args.ips:
        parser.print_help()
        sys.exit(1)

    output = {}
    for raw_ip in args.ips:
        valid_ip, err = validate_public_ipv4(raw_ip)
        if err:
            output[raw_ip] = {"ok": False, "state": err, "note": "skipped_before_network_request"}
        else:
            output[valid_ip] = inspect_ip(
                valid_ip,
                include_net_coffee=args.include_net_coffee,
                with_experimental_dnsbl=args.with_experimental_dnsbl,
                include_http_ipapi=args.include_http_ipapi,
            )
    print(json.dumps(output, ensure_ascii=False, indent=2))
