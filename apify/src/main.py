#!/usr/bin/env python3
"""LinkVet Actor: vet a GitHub repo or pasted files before adopting them.

Input: {"githubUrl": "https://github.com/owner/repo"}
    or {"files": [{"name": "SKILL.md", "content": "..."}]}
Output: one dataset item with verdict BLOCK/REVIEW/PASS and findings.
Static scan only; target code is never executed.
"""
import io
import json
import os
import re
import sys
import tempfile
import urllib.request
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import audit_skill  # noqa: E402


def scan_files(files):
    findings = []
    for item in files:
        name = item.get("name", "input")
        for lineno, line in enumerate(
                item.get("content", "").splitlines(), 1):
            for severity, category, regex, why in audit_skill.COMPILED:
                if regex.search(line):
                    findings.append({
                        "severity": severity, "category": category,
                        "file": name, "line": lineno, "why": why,
                        "evidence": line.strip()[:160]})
    verdict = ("BLOCK" if any(f["severity"] == "BLOCK" for f in findings)
               else "REVIEW" if findings else "PASS")
    return {"verdict": verdict, "findings": findings,
            "note": "Static scan only. PASS is not proof of safety."}


def scan_github(url):
    match = re.match(r"https://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?/?$",
                     url.strip())
    if not match:
        raise ValueError("githubUrl must look like "
                         "https://github.com/owner/repo")
    owner, repo = match.groups()
    archive = f"https://codeload.github.com/{owner}/{repo}/zip/HEAD"
    request = urllib.request.Request(
        archive, headers={"User-Agent": "link-vet-actor"})
    with urllib.request.urlopen(request, timeout=60) as response:
        payload = response.read()
    with tempfile.TemporaryDirectory() as tmp:
        with zipfile.ZipFile(io.BytesIO(payload)) as zf:
            for member in zf.namelist():
                target = os.path.realpath(os.path.join(tmp, member))
                if not target.startswith(os.path.realpath(tmp) + os.sep):
                    raise ValueError("unsafe path in archive")
            zf.extractall(tmp)
        roots = [os.path.join(tmp, d) for d in os.listdir(tmp)]
        root = roots[0] if len(roots) == 1 else tmp
        result = audit_skill.audit(root)
        result["target"] = url
        return result


async def main():
    try:
        from apify import Actor
    except ImportError:
        Actor = None
    if Actor is None:  # local test mode
        data = json.loads(os.environ.get("INPUT", "{}"))
        result = (scan_github(data["githubUrl"]) if data.get("githubUrl")
                  else scan_files(data.get("files", [])))
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return
    async with Actor:
        data = await Actor.get_input() or {}
        result = (scan_github(data["githubUrl"]) if data.get("githubUrl")
                  else scan_files(data.get("files", [])))
        await Actor.push_data(result)
        try:
            await Actor.charge(event_name="vet-report")
        except Exception:
            pass  # charging is optional until monetization is enabled


if __name__ == "__main__":
    import asyncio
    asyncio.run(main())
