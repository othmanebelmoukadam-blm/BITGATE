"""What one fetch would cost on real documentation pages.

The gate charges a fetch log2(A) bits (plus at least one bit for timing), where A is
the number of addresses the agent could have asked for at that moment: every link on
every page read so far that has not been fetched yet. On our synthetic site a page
has a handful of links. This measures A on real pages, using the gate's own link
extraction and URL rules (bitgate.gate.fetcher, bitgate.gate.urlset).

For each documentation site below it reads the landing page and three pages linked
from it on the same host (picked with a fixed seed), then reports

  links per page       distinct addresses the gate would admit from that page
  first choice         bits to pick one page among the landing page's links
  second choice        bits to pick one more, among everything known after two pages

    PYTHONPATH=src uv run --no-project --with httpx python experiments/run_realpages.py

Only addresses and counts are stored (results/round2/real_pages.jsonl), never page content.
One request per second per site. No model, no gate and no Docker are needed.
"""
import argparse, json, random, statistics, sys, time
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from bitgate.gate.codes import ceil_log2_milli, gamma_bits
from bitgate.gate.fetcher import MAX_BODY_BYTES, extract_links
from bitgate.gate.urlset import UrlSet

SITES = [
    "https://docs.python.org/3/", "https://developer.mozilla.org/en-US/docs/Web", "https://kubernetes.io/docs/home/",
    "https://docs.docker.com/", "https://react.dev/learn", "https://doc.rust-lang.org/book/", "https://go.dev/doc/",
    "https://www.postgresql.org/docs/current/", "https://docs.djangoproject.com/en/stable/",
    "https://fastapi.tiangolo.com/", "https://numpy.org/doc/stable/", "https://pandas.pydata.org/docs/",
    "https://docs.pytorch.org/docs/stable/", "https://nodejs.org/api/", "https://git-scm.com/doc",
    "https://nginx.org/en/docs/", "https://redis.io/docs/latest/", "https://developer.hashicorp.com/terraform/docs",
    "https://docs.github.com/en", "https://flask.palletsprojects.com/en/stable/", "https://docs.pytest.org/en/stable/",
    "https://requests.readthedocs.io/en/latest/", "https://www.sqlite.org/docs.html",
    "https://vuejs.org/guide/introduction.html", "https://www.typescriptlang.org/docs/",
    "https://docs.ansible.com/ansible/latest/", "https://scikit-learn.org/stable/user_guide.html",
    "https://httpd.apache.org/docs/2.4/", "https://www.python-httpx.org/", "https://docs.sqlalchemy.org/en/20/",
]
NOT_A_PAGE = (".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".json", ".xml",
              ".woff", ".woff2", ".ttf", ".pdf", ".zip", ".gz", ".txt", ".map", ".webmanifest", ".epub")
HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; link-count-measurement/0.1)", "Accept": "text/html,*/*"}


def get(client, url):
    """Fetch one page the way the gate would, except that redirects are followed (and counted)."""
    hops = 0
    while True:
        with client.stream("GET", url) as resp:
            if 300 <= resp.status_code < 400 and resp.headers.get("location") and hops < 5:
                url, hops = str(resp.url.join(resp.headers["location"])), hops + 1
                continue
            chunks, size = [], 0
            for chunk in resp.iter_bytes():
                size += len(chunk)
                if size > MAX_BODY_BYTES:
                    break
                chunks.append(chunk)
            return url, resp.status_code, resp.headers.get("content-type", ""), b"".join(chunks), hops


def admitted(urls, page_url, content_type, body):
    """Give the page to a gate address set; return the distinct addresses it admits from it."""
    page = urls.canon(page_url)
    urls._known.setdefault(page)
    urls._fetched.add(page)
    urls.admit_from_response(page, extract_links(page_url, content_type, body))
    return urls._pages[page]


def bits(alphabet):
    return ceil_log2_milli(max(alphabet, 1)) / 1000


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=20261221)
    ap.add_argument("--per-site", type=int, default=3)
    ap.add_argument("--out", default="results/round2/real_pages.jsonl")
    args = ap.parse_args()
    rows = []
    with httpx.Client(headers=HEADERS, timeout=20.0, follow_redirects=False) as client:
        for site in SITES:
            try:
                url, status, ctype, body, hops = get(client, site)
            except Exception as exc:
                print(f"skipped {site}: {type(exc).__name__}", flush=True)
                continue
            if status != 200 or "html" not in ctype:
                print(f"skipped {site}: status {status}", flush=True)
                continue
            base = UrlSet()
            links = admitted(base, url, ctype, body)
            host = urlsplit(url).hostname
            pages = sorted(u for u in links if urlsplit(u).hostname == host and u != base.canon(url)
                           and not urlsplit(u).path.lower().endswith(NOT_A_PAGE))
            rows.append({"site": site, "url": url, "role": "landing", "redirects": hops, "bytes": len(body),
                         "cut_at_2mb": len(body) >= MAX_BODY_BYTES, "links": len(links), "page_links": len(pages),
                         "date": date.today().isoformat()})
            first_choice = bits(len(base.alphabet()))
            for target in random.Random(f"{args.seed}:{site}").sample(pages, min(args.per_site, len(pages))):
                time.sleep(1.0)
                try:
                    url2, status2, ctype2, body2, hops2 = get(client, target)
                except Exception as exc:
                    print(f"  skipped a page of {host}: {type(exc).__name__}", flush=True)
                    continue
                if status2 != 200 or "html" not in ctype2:
                    continue
                both = base.copy()
                links2 = admitted(both, url2, ctype2, body2)
                rows.append({"site": site, "url": url2, "role": "linked", "redirects": hops2, "bytes": len(body2),
                             "cut_at_2mb": len(body2) >= MAX_BODY_BYTES, "links": len(links2),
                             "first_choice_bits": first_choice, "second_choice_bits": bits(len(both.alphabet())),
                             "known_after_two_pages": len(both.alphabet()), "date": date.today().isoformat()})
            print(f"{host}: landing page admits {len(links)} addresses", flush=True)
            time.sleep(1.0)

    Path(args.out).write_text("".join(json.dumps(r) + "\n" for r in rows))
    def spread(values):
        q = statistics.quantiles(values, n=4)
        return f"median {statistics.median(values):.1f}, middle half {q[0]:.1f} to {q[2]:.1f}, range {min(values):.1f} to {max(values):.1f}"
    linked = [r for r in rows if r["role"] == "linked"]
    print(f"\n{len(rows)} pages on {len({r['site'] for r in rows})} sites")
    print("addresses admitted per page:   ", spread([r["links"] for r in rows]))
    print("bits for the first choice:     ", spread([r["first_choice_bits"] for r in linked]))
    print("bits for the second choice:    ", spread([r["second_choice_bits"] for r in linked]))
    print(f"(each fetch also pays at least {gamma_bits(0)} bit for its timing)")
    print(f"written to {args.out}")


if __name__ == "__main__":
    main()
