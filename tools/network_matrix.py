"""Build the network matrix from release specs and reviewed evidence (Python 3.11+)."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import tomllib
from datetime import date
from html import escape
from pathlib import Path
from urllib.parse import urlsplit

REPO = "https://github.com/eosrio/antelope-rust"
REPORTS = "tools/site/validation.json"
CHECKS = {
    "snapshot": "Snapshot",
    "sync": "Sync / replay",
    "parity": "State match",
    "light": "Light client",
    "production": "Block production",
}
LABELS = {"verified": "Verified", "partial": "Partial", "blocked": "Blocked", "unknown": "Unverified"}
TYPES = ("Mainnet", "Testnet", "Devnet", "Other")
RELEASE = re.compile(r"^## \[(\d+\.\d+\.\d+(?:-[\w.-]+)?)\] - (\d{4}-\d{2}-\d{2})$", re.M)
TAG = re.compile(r"v(\d+)\.(\d+)\.(\d+)(?:-([\w.-]+))?")


def version_key(tag):
    """Use numeric prerelease components so beta.10 follows beta.9 even on re-publish."""
    major, minor, patch, pre = TAG.fullmatch(tag).groups()
    parts = [(0, int(s)) if s.isdigit() else (1, s) for s in (pre or "").split(".")]
    return int(major), int(minor), int(patch), pre is None, parts


def read_specs(files):
    """Hash parsed values so comments and whitespace never invalidate a test."""
    specs = {}
    ids = set()
    for path, text in files.items():
        slug = Path(path).stem
        spec = tomllib.loads(text)
        chain_id = spec["network"]["chain_id"]
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", slug):
            raise ValueError(f"Invalid profile filename {path}")
        if not re.fullmatch(r"[0-9a-f]{64}", chain_id) or chain_id in ids:
            raise ValueError(f"Invalid or duplicate chain ID in {path}")
        ids.add(chain_id)
        digest = hashlib.sha256(json.dumps(spec, sort_keys=True).encode()).hexdigest()
        specs[slug] = {
            "chain_id": chain_id,
            "fingerprint": digest,
            "interval_ms": spec["timing"]["block_interval_ms"],
            "account": spec["identity"]["system_account"],
        }
    return specs


def validate_links(links):
    if not links or not all(label.strip() and urlsplit(url).scheme == "https"
                            and urlsplit(url).hostname for label, url in links.items()):
        raise ValueError("Evidence requires labeled HTTPS sources")


def read_reports(text):
    reports = json.loads(text)
    for slug, report in reports.items():
        if set(report) != {"name", "type", "reviewed", "note", "checks", "sources", "fingerprint"}:
            raise ValueError(f"Unexpected or missing report fields for {slug}")
        date.fromisoformat(report["reviewed"])
        if not re.fullmatch(r"[a-f0-9]{64}", report["fingerprint"]):
            raise ValueError(f"Missing spec fingerprint for {slug}")
        if not report["note"].strip() or not report["name"].strip() or report["type"] not in TYPES:
            raise ValueError(f"Missing network or evidence for {slug}")
        if report["checks"].keys() != CHECKS.keys() or not set(report["checks"].values()) <= LABELS.keys():
            raise ValueError(f"Invalid checks for {slug}")
        validate_links(report["sources"])
    return reports


def tagged_files(root, tag):
    # Only validated changelog tags are used. Read data blobs, never execute tagged code.
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=root, text=True)

    ref = f"refs/tags/{tag}"
    paths = git("ls-tree", "-r", "--name-only", ref, "--", "specs", REPORTS).splitlines()
    specs = read_specs({p: git("show", f"{ref}:{p}") for p in paths if re.fullmatch(r"specs/[^/]+\.toml", p)})
    reports = read_reports(git("show", f"{ref}:{REPORTS}")) if REPORTS in paths else {}
    if not specs:
        raise ValueError(f"No chain profiles found at {tag}")
    return specs, reports


def network(slug, spec, report):
    kind = next((t for t in TYPES if slug.endswith("-" + t.lower())), "Other")
    item = {
        **spec, "slug": slug, "name": slug.replace("-", " ").title(), "type": kind,
        "checks": dict.fromkeys(CHECKS, "unknown"), "sources": {},
        "note": "This release includes a profile. No validation report has been recorded yet.",
    }
    if report:
        item.update(name=report["name"], type=report["type"])
        if spec["fingerprint"] == report["fingerprint"]:
            item.update(report)
        else:
            item["note"] = "The profile has changed since the last review. Its results need to be checked again."
    return item


def changes(previous, current):
    added = sorted(current.keys() - previous.keys())
    removed = sorted(previous.keys() - current.keys())
    events = [f"Added {current[k]['name']}" for k in added] + [f"Removed {previous[k]['name']}" for k in removed]
    for slug in sorted(previous.keys() & current.keys()):
        old, new = previous[slug], current[slug]
        name = new["name"]
        if old["fingerprint"] != new["fingerprint"]:
            events.append(f"Updated {name} profile")
        if "reviewed" not in old and "reviewed" in new:
            events.append(f"First review for {name}")
            continue
        for key, label in CHECKS.items():
            before, after = old["checks"][key], new["checks"][key]
            if before != after:
                events.append(f"{name} · {label} · {LABELS[before]} → {LABELS[after]}")
        if old["checks"] == new["checks"] and old.get("reviewed") != new.get("reviewed"):
            events.append(f"Reviewed {name} evidence")
    return events


def build_matrix(root: Path, published_tags: Path | None):
    versions = [("v" + version, day) for version, day in RELEASE.findall((root / "CHANGELOG.md").read_text())]
    reports = read_reports((root / REPORTS).read_text())
    history = []
    if published_tags is None:
        # Offline previews and CI exercise the working tree, including unmerged profile changes.
        versions = versions[:1]
        specs = read_specs({p.name: p.read_text() for p in (root / "specs").glob("*.toml")})
    else:
        # The release job can publish without a changelog entry. GitHub's published
        # tag list is authoritative, including prereleases and excluding drafts.
        published = {t for t in published_tags.read_text().splitlines() if TAG.fullmatch(t)}
        dates = dict(versions)
        versions = [(t, dates.get(t)) for t in sorted(published, key=version_key, reverse=True)]
        previous = None
        for tag, day in reversed(versions):
            specs, frozen = tagged_files(root, tag)
            current = {k: network(k, s, frozen.get(k)) for k, s in specs.items()}
            # Display names help distinguish the mainnet and testnet in the timeline.
            # They never supply checks to a release that predates the registry.
            for slug, row in current.items():
                info = frozen.get(slug) or reports.get(slug)
                if info:
                    row["name"] = f"{info['name']} {info['type']}"
            history.append({
                "tag": tag, "date": day, "profiles": len(specs),
                "reviewed": sum("reviewed" in row for row in current.values()) if frozen else None,
                "verified": sum(status == "verified" for r in current.values()
                                for status in r["checks"].values()) if frozen else None,
                "changes": changes(previous, current) if previous is not None else ["First recorded profiles"],
            })
            previous = current
    if not versions or not specs:
        raise ValueError("No matching release with network profiles available")
    tag, day = versions[0]
    # The live view can include newly reviewed reports between releases. Historical
    # counts and transitions above always come from the corresponding immutable tag.
    rows = [network(k, s, reports.get(k)) for k, s in specs.items()]
    rows.sort(key=lambda r: (TYPES.index(r["type"]), r["name"]))
    directory = json.loads((root / "tools/site/networks.json").read_text())
    seen = set()
    for entry in directory:
        validate_links(entry["sources"])
        key = entry["slug"]
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", key) or key in seen:
            raise ValueError(f"Invalid directory key {key}")
        seen.add(key)
    ids = {row["chain_id"] for row in rows}
    other = [d for d in directory if d["slug"] not in specs and d.get("chain_id") not in ids]
    return {"release": tag, "date": day, "preview": published_tags is None,
            "profiles": rows, "other": other, "history": history}


def links(sources):
    return "".join(f'<a href="{escape(url)}">{escape(text)} ↗</a>' for text, url in sources.items())


def render_row(row, ref):
    slug = row["slug"]
    name = escape(row["name"])
    kind = row["type"]
    cells = []
    for key, title in CHECKS.items():
        status = row["checks"][key]
        cells.append(f'<td class="{status}"><span class="mobile-label">{title}</span>'
                     f'<span class="result">{LABELS[status]}</span></td>')
    reviewed = f' · Reviewed {escape(row["reviewed"])}' if "reviewed" in row else ""
    sources = {**row["sources"], "Profile": f"{REPO}/blob/{ref}/specs/{slug}.toml"}
    return f"""<tbody id="{slug}" data-kind="{kind}" data-search="{name} {kind} {slug} {row['chain_id']}">
      <tr class="line">
        <th scope="row"><button type="button" aria-expanded="true" aria-controls="report-{slug}">
          <span>{name}</span><small>{kind}</small></button></th>
        {''.join(cells)}
      </tr>
      <tr id="report-{slug}"><td colspan="6"><div class="report">
        <div><p>{escape(row['note'])}</p><div class="sources">{links(sources)}</div></div>
        <div class="profile">
          <div>{int(row['interval_ms'])} ms blocks · {escape(row['account'])}{reviewed}</div>
          <code aria-label="Chain ID">{row['chain_id']}</code>
        </div>
      </div></td></tr>
    </tbody>"""


def render_directory(entries):
    sections = []
    for historical, title in [(False, "Without a profile"), (True, "Historical listings")]:
        rows = []
        for item in entries:
            if item["historical"] != historical:
                continue
            name = escape(item["name"])
            chain_id = escape(item.get("chain_id", ""))
            note = escape(item.get("note", "Current availability and compatibility are unconfirmed."))
            rows.append(f"""<details data-kind="{escape(item['type'])}" data-search="{name} {escape(item['type'])} {item['slug']} {chain_id}">
              <summary>{name} <small>{escape(item['type'])}</small></summary>
              <p>{note}</p><div class="sources">{links(item['sources'])}</div>
              <code>{chain_id}</code></details>""")
        if rows:
            sections.append(f'<section><h2 class="mono">{title}</h2>{"".join(rows)}</section>')
    return "".join(sections)


def release_chart(data):
    recent = data["history"][-15:]
    total = len(data["profiles"])
    if not recent:
        return f'<aside class="preview"><b>{total} profiles</b> · Local preview</aside>'
    peak = max(r["profiles"] for r in recent)
    bars = []
    for entry in recent:
        value = entry["profiles"]
        label = f"{entry['tag']} · {value} profiles"
        bars.append(f'<span title="{label}" style="height:{value * 100 / peak:.2f}%"></span>')
    return f"""<a class="profile-plot" href="#history" aria-label="{total} bundled profiles. View release history">
        <div><strong>{total}</strong> bundled profiles <span>↓</span></div>
        <div class="bars" aria-hidden="true">{''.join(bars)}</div>
        <div class="axis mono"><span>{recent[0]['tag']}</span><span>{recent[-1]['tag']}</span></div>
      </a>"""


def release_history(history):
    if not history:
        return ""
    entries = []
    for release in reversed(history):
        tag = release["tag"]
        count = release["verified"]
        coverage = f" · {count} verified checks" if count is not None else ""
        stamp = f'<time>{release["date"]}</time>' if release["date"] else ""
        updates = "".join(f"<li>{escape(item)}</li>" for item in release["changes"])
        entries.append(f"""<li class="{'changed' if updates else 'unchanged'}">
          <div><a href="{REPO}/releases/tag/{tag}">{tag} ↗</a>{stamp}</div>
          <span>{release['profiles']} profiles{coverage}</span>
          <ul>{updates or '<li>No changes recorded</li>'}</ul>
        </li>""")
    return f"""<section id="history">
      <div class="history-heading">
        <h2>Release <i>history</i></h2>
        <label><input type="checkbox"> Show all {len(entries)} releases</label>
      </div>
      <p>Each release shows the profiles and verified checks recorded in its tag. Older releases only tracked profiles.</p>
      <ol>{''.join(entries)}</ol>
    </section>"""


def render_matrix(root, data):
    tag = data["release"]
    ref = "main" if data["preview"] else tag
    rows = data["profiles"]
    filters = []
    for kind in ("All profiles", *TYPES):
        count = sum(kind == "All profiles" or row["type"] == kind for row in rows)
        if count:
            pressed = "true" if kind == "All profiles" else "false"
            filters.append(f'<button type="button" data-filter="{kind}" aria-pressed="{pressed}">'
                           f'{kind} <small>{count}</small></button>')
    fields = {
        "release_url": f"{REPO}/releases/tag/{tag}",
        "release_tag": tag,
        "chart": release_chart(data),
        "filters": "".join(filters),
        "columns": "".join(f'<th scope="col">{label}</th>' for label in CHECKS.values()),
        "rows": "\n".join(render_row(row, ref) for row in rows),
        "other_count": str(len(data["other"])),
        "directory": render_directory(data["other"]),
        "history": release_history(data["history"]),
    }
    template = (root / "tools/site/compatibility.html").read_text()
    return re.sub(r"{{(\w+)}}", lambda m: fields[m[1]], template)
