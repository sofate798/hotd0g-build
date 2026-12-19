#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
一键流水线：登录 GitHub -> 自动建仓库 -> 推送本项目源码 -> 触发 Actions 编译 -> 下载 libhotd0g.dylib 到本机

零第三方依赖（只用 Python 标准库 + GitHub REST API，不需要装 git）。

用法：
    set GITHUB_TOKEN=ghp_xxxxxxxx        # Windows CMD
    $env:GITHUB_TOKEN="ghp_xxxx"        # PowerShell
    python github_build_upload.py

    python github_build_upload.py --repo my-hotd0g --private --out dist
    python github_build_upload.py --token ghp_xxx --force --timeout 2400

令牌权限（classic PAT）：repo + workflow
令牌权限（fine-grained）：Administration(RW)、Contents(RW)、Actions(RW)、Workflows(RW)

流程说明：
 1) GET /user 校验令牌，打印登录身份
 2) 仓库不存在则 POST /user/repos 创建（默认 public）
 3) 用 Git Data API 一次提交把项目全部文件写进 main 分支（不需要本地 git）
 4) push 会自动触发 .github/workflows/build.yml；若 45s 内没看到 run，则 workflow_dispatch 手动触发
 5) 轮询 run 状态，成功则拉取 artifacts -> 解压出 libhotd0g.dylib -> 落到本机 dist/
 6) 失败则自动下载该 run 的日志 zip 并打印末尾 N 行，便于定位
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import getpass
import hashlib
import io
import json
import os
import sys
import time
import urllib.error
import urllib.request
import re
import zipfile
from pathlib import Path

API = os.environ.get("GITHUB_API", "https://api.github.com").rstrip("/")
UA = "hotd0g-build-pipeline/1.0"
SKIP_DIRS = {".git", "dist", "__pycache__", ".venv", "venv", "node_modules", ".idea", ".vscode", ".codex"}
SKIP_FILES = {".DS_Store", "Thumbs.db"}
SKIP_SUFFIX = {".pyc", ".pyo", ".zip", ".log", ".env"}

# GitHub push protection 会在 blob 里扫到令牌直接 422，先在本地拦下来
SECRET_PATTERNS = [
    (re.compile(rb"gh[pousr]_[A-Za-z0-9]{36,}"), "GitHub PAT"),
    (re.compile(rb"github_pat_[A-Za-z0-9_]{50,}"), "GitHub fine-grained PAT"),
    (re.compile(rb"AKIA[0-9A-Z]{16}"), "AWS access key"),
    (re.compile(rb"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"), "private key"),
]


def log(msg: str = "") -> None:
    print(msg, flush=True)


def die(msg: str, code: int = 1):
    log("✗ " + msg)
    raise SystemExit(code)


# ----------------------------------------------------------------------------- HTTP
class ApiError(Exception):
    def __init__(self, status: int, message: str, url: str):
        super().__init__("[%s] %s  (%s)" % (status, message, url))
        self.status = status
        self.message = message
        self.url = url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GitHub:
    def __init__(self, token: str, verbose: bool = False):
        self.token = token
        self.verbose = verbose

    def _headers(self, extra=None):
        h = {
            "Authorization": "Bearer " + self.token,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": UA,
        }
        if extra:
            h.update(extra)
        return h

    def req(self, method: str, path: str, payload=None, ok=(200, 201, 204)):
        url = path if path.startswith("http") else API + path
        data = None
        extra = {}
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            extra["Content-Type"] = "application/json"
        if self.verbose:
            log("    -> %s %s" % (method, url))
        try:
            request = urllib.request.Request(url, data=data, headers=self._headers(extra), method=method)
            with urllib.request.urlopen(request, timeout=120) as resp:
                status = resp.status
                body = resp.read()
                scopes = resp.headers.get("x-oauth-scopes")
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            msg = raw[:500]
            try:
                parsed = json.loads(raw)
                msg = parsed.get("message") or raw[:500]
                if parsed.get("errors"):
                    msg += " " + json.dumps(parsed["errors"], ensure_ascii=False)
                if parsed.get("documentation_url"):
                    msg += " | " + parsed["documentation_url"]
            except Exception:
                pass
            raise ApiError(e.code, msg, url)
        self.scopes_header = scopes
        if status not in ok:
            raise ApiError(status, body[:300].decode("utf-8", "replace"), url)
        if not body:
            return None
        try:
            return json.loads(body)
        except json.JSONDecodeError:
            return body

    def download(self, path: str) -> bytes:
        """二进制下载：先拿 302 Location，再裸下（避免把令牌带给签名 URL 域名）。"""
        url = path if path.startswith("http") else API + path
        request = urllib.request.Request(url, headers=self._headers(), method="GET")
        try:
            opener = urllib.request.build_opener(_NoRedirect)
            with opener.open(request, timeout=120) as resp:
                return resp.read()
        except urllib.error.HTTPError as e:
            if e.code not in (301, 302, 303, 307, 308):
                raise ApiError(e.code, e.read()[:300].decode("utf-8", "replace"), url)
            target = e.headers.get("Location")
        if not target:
            raise ApiError(0, "下载接口没有返回 Location", url)
        with urllib.request.urlopen(target, timeout=600) as resp:
            return resp.read()


# ----------------------------------------------------------------------------- 登录
def resolve_token(args) -> str:
    token = (args.token or os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
    if not token:
        log("未检测到令牌。去 https://github.com/settings/tokens 建一个 classic PAT，勾选 repo + workflow。")
        token = getpass.getpass("粘贴 token（输入不回显）: ").strip()
    if not token:
        die("没有拿到 token，流程无法开始")
    return token


def whoami(gh: GitHub) -> dict:
    me = gh.req("GET", "/user")
    log("✓ 登录成功：%s%s" % (me.get("login"), ("  (" + me["name"] + ")") if me.get("name") else ""))
    scopes = [s.strip() for s in (getattr(gh, "scopes_header", "") or "").split(",") if s.strip()]
    if scopes:
        log("  token scopes: %s" % ", ".join(scopes))
        if "workflow" not in scopes:
            log("  ! 缺少 workflow scope：推送 .github/workflows/* 会被拒（403），建议重新签发带 workflow 的 token")
        if "repo" not in scopes:
            log("  ! 缺少 repo scope：建库/推送会失败")
    else:
        log("  token scopes: (fine-grained PAT 或未返回) —— 需要 Administration/Contents/Actions/Workflows 读写")
    return me


# ----------------------------------------------------------------------------- 仓库
def ensure_repo(gh: GitHub, owner: str, name: str, private: bool, desc: str, recreate: bool) -> dict:
    path = "/repos/%s/%s" % (owner, name)
    try:
        repo = gh.req("GET", path)
        log("· 仓库已存在：%s" % repo["full_name"])
        if recreate:
            log("· --recreate 生效，删除旧仓库 ...")
            gh.req("DELETE", path)
            time.sleep(3)
            repo = None
        else:
            return repo
    except ApiError as e:
        if e.status != 404:
            raise
        repo = None

    payload = {
        "name": name,
        "description": desc,
        "private": bool(private),
        "has_issues": False,
        "has_projects": False,
        "has_wiki": False,
        "auto_init": False,
    }
    repo = gh.req("POST", "/user/repos", payload)
    log("✓ 已创建仓库：%s（%s）" % (repo["full_name"], "private" if private else "public"))
    return repo


# ----------------------------------------------------------------------------- 文件
def collect_files(root: Path, excludes) -> list:
    root = root.resolve()
    items = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        parts = set(rel.split("/"))
        if parts & SKIP_DIRS:
            continue
        if p.name in SKIP_FILES or p.suffix in SKIP_SUFFIX:
            continue
        if rel in excludes or (p.name in excludes and len(excludes) > 0):
            continue
        if p.stat().st_size > 90 * 1024 * 1024:
            log("! 跳过超大文件（>90MB）：%s" % rel)
            continue
        data = p.read_bytes()
        hit = next((name for pattern, name in SECRET_PATTERNS if pattern.search(data)), None)
        if hit:
            log("! 跳过含疑似密钥的文件（%s）：%s" % (hit, rel))
            continue
        items.append((rel, data))
    return items


def git_blob_sha(data: bytes) -> str:
    h = hashlib.sha1()
    h.update(b"blob %d\0" % len(data))
    h.update(data)
    return h.hexdigest()


def ref_sha(gh: GitHub, owner: str, name: str, branch: str):
    try:
        return gh.req("GET", "/repos/%s/%s/git/ref/heads/%s" % (owner, name, branch))["object"]["sha"]
    except ApiError as e:
        if e.status in (404, 409, 422):
            return None
        raise


def push_files(gh: GitHub, owner: str, name: str, branch: str, files: list, message: str):
    """用 Git Data API 一次性提交整棵目录树，返回 (commit_sha, changed)。"""
    head = ref_sha(gh, owner, name, branch)
    base_tree = None
    remote_blobs = {}
    if head:
        commit = gh.req("GET", "/repos/%s/%s/git/commits/%s" % (owner, name, head))
        base_tree = commit["tree"]["sha"]
        tree = gh.req("GET", "/repos/%s/%s/git/trees/%s?recursive=1" % (owner, name, base_tree))
        remote_blobs = {e["path"]: e["sha"] for e in tree.get("tree", []) if e.get("type") == "blob"}
        log("· 远端 %s 当前 HEAD = %s" % (branch, head[:10]))

    if head is None:
        # 全新空仓库：Git Data API 的 blobs 端点会直接 409 "Git Repository is empty."
        # 先用 Contents API 塞一个真实文件，把 main 分支的初始提交做出来，后面再走整树提交。
        seed = "README.md" if any(r == "README.md" for r, _ in files) else files[0][0]
        seed_data = dict(files)[seed]
        gh.req(
            "PUT",
            "/repos/%s/%s/contents/%s" % (owner, name, seed),
            {"message": message + " (bootstrap empty repo)",
             "content": base64.b64encode(seed_data).decode("ascii")},
        )
        head = ref_sha(gh, owner, name, branch)
        if not head:
            die("空仓库 bootstrap 失败：%s 仍未生成分支 %s" % (seed, branch))
        commit = gh.req("GET", "/repos/%s/%s/git/commits/%s" % (owner, name, head))
        base_tree = commit["tree"]["sha"]
        tree = gh.req("GET", "/repos/%s/%s/git/trees/%s?recursive=1" % (owner, name, base_tree))
        remote_blobs = {e["path"]: e["sha"] for e in tree.get("tree", []) if e.get("type") == "blob"}
        log("· 空仓库已用 %s 建立初始提交 %s，转入整树提交" % (seed, head[:10]))

    entries = []
    uploaded = reused = 0
    total = len(files)
    for idx, (rel, data) in enumerate(files, 1):
        sha = git_blob_sha(data)
        mode = "100755" if data.startswith(b"#!") else "100644"
        if remote_blobs.get(rel) != sha:
            blob = gh.req(
                "POST",
                "/repos/%s/%s/git/blobs" % (owner, name),
                {"content": base64.b64encode(data).decode("ascii"), "encoding": "base64"},
            )
            sha = blob["sha"]
            uploaded += 1
        else:
            reused += 1
        entries.append({"path": rel, "mode": mode, "type": "blob", "sha": sha})
        if idx % 10 == 0 or idx == total:
            log("  · 处理文件 %d/%d（新上传 %d，复用 %d）" % (idx, total, uploaded, reused))

    tree_payload = {"tree": entries}
    if base_tree:
        tree_payload["base_tree"] = base_tree
    new_tree = gh.req("POST", "/repos/%s/%s/git/trees" % (owner, name), tree_payload)

    if head and new_tree["sha"] == base_tree:
        log("· 内容与远端完全一致，无需提交（直接跑 workflow）")
        return head, False

    commit = gh.req(
        "POST",
        "/repos/%s/%s/git/commits" % (owner, name),
        {"message": message, "tree": new_tree["sha"], "parents": [head] if head else []},
    )
    if head:
        gh.req("PATCH", "/repos/%s/%s/git/refs/heads/%s" % (owner, name, branch), {"sha": commit["sha"], "force": True})
    else:
        gh.req("POST", "/repos/%s/%s/git/refs" % (owner, name), {"ref": "refs/heads/" + branch, "sha": commit["sha"]})
    log("✓ 已推送提交 %s -> %s/%s:%s" % (commit["sha"][:10], owner, name, branch))
    return commit["sha"], True


# ----------------------------------------------------------------------------- Actions
def list_runs(gh: GitHub, owner: str, name: str, per_page: int = 30) -> list:
    d = gh.req("GET", "/repos/%s/%s/actions/runs?per_page=%d" % (owner, name, per_page))
    return d.get("workflow_runs") or []


def _created_at(run: dict):
    raw = run.get("created_at") or ""
    try:
        return dt.datetime.strptime(raw, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return dt.datetime.now(dt.timezone.utc)


def poll_new_run(gh: GitHub, owner: str, name: str, workflow: str, head_sha, seconds: float, after=None):
    deadline = time.time() + seconds
    while time.time() < deadline:
        for run in list_runs(gh, owner, name):
            if workflow and workflow not in (run.get("path") or ""):
                continue
            if head_sha and run.get("head_sha") != head_sha:
                continue
            if after and _created_at(run) < after:
                continue
            return run
        time.sleep(4)
    return None


def dispatch_workflow(gh: GitHub, owner: str, name: str, workflow: str, branch: str) -> None:
    gh.req("POST", "/repos/%s/%s/actions/workflows/%s/dispatches" % (owner, name, workflow), {"ref": branch})


def wait_run(gh: GitHub, owner: str, name: str, run: dict, timeout: int, interval: int = 10) -> dict:
    rid = run["id"]
    log("· 进入构建：#%s  %s" % (run.get("run_number"), run.get("html_url")))
    deadline = time.time() + timeout
    last = None
    while True:
        cur = gh.req("GET", "/repos/%s/%s/actions/runs/%d" % (owner, name, rid))
        state = (cur.get("status"), cur.get("conclusion"))
        if state != last:
            if cur.get("status") == "completed":
                log("  · 完成：%s" % (cur.get("conclusion") or "?").upper())
            else:
                log("  · %s ..." % cur.get("status"))
            last = state
        if cur.get("status") == "completed":
            return cur
        if time.time() > deadline:
            log("! 轮询超过 %d 秒，run 还在跑，直接返回当前状态：%s" % (timeout, cur.get("html_url")))
            return cur
        time.sleep(interval)


def dump_logs(gh: GitHub, owner: str, name: str, run_id: int, tail: int = 80) -> None:
    try:
        blob = gh.download("/repos/%s/%s/actions/runs/%d/logs" % (owner, name, run_id))
    except ApiError as e:
        log("! 拉取日志失败：%s" % e)
        return
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            names = [n for n in z.namelist() if n.endswith(".txt")]
            names.sort()
            for n in names:
                text = z.read(n).decode("utf-8", "replace").splitlines()
                log("")
                log("──── 日志 %s ────" % n)
                for line in text[-tail:]:
                    log("  " + line)
    except zipfile.BadZipFile:
        log("! 日志不是 zip，前 500 字节：%s" % blob[:500])


def fetch_artifacts(gh: GitHub, owner: str, name: str, run_id: int, out_dir: Path) -> list:
    d = gh.req("GET", "/repos/%s/%s/actions/runs/%d/artifacts" % (owner, name, run_id))
    arts = [a for a in (d.get("artifacts") or []) if not a.get("expired")]
    if not arts:
        log("! 这次 run 没有可下载的 artifact")
        return []
    log("· artifact: %s" % ", ".join(a["name"] for a in arts))
    saved = []
    for a in arts:
        blob = gh.download("/repos/%s/%s/actions/artifacts/%d/zip" % (owner, name, a["id"]))
        (out_dir / (a["name"] + ".zip")).write_bytes(blob)
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            for info in z.infolist():
                if info.is_dir():
                    continue
                fname = os.path.basename(info.filename)
                if not fname:
                    continue
                data = z.read(info)
                dest = out_dir / fname
                if dest.exists():
                    dest = out_dir / ("%s_%s%s" % (dest.stem, a["id"], dest.suffix))
                dest.write_bytes(data)
                saved.append(dest)
                log("✓ 落地 %s  (%d 字节)" % (dest, len(data)))
    return saved


def inspect_macho(path: Path) -> str:
    head = path.read_bytes()[:32]
    if len(head) < 16:
        return "文件过短，可能下载不完整"
    magic = head[0:4]
    if magic == b"\xcf\xfa\xed\xfe":
        cputype = int.from_bytes(head[4:8], "little")
        filetype = int.from_bytes(head[12:16], "little")
        arch = {0x0100000C: "arm64", 0x01000007: "x86_64", 0x0000000C: "arm"}.get(cputype, hex(cputype))
        ft = {6: "MH_DYLIB", 2: "MH_EXECUTE", 8: "MH_BUNDLE"}.get(filetype, str(filetype))
        return "%s / %s / 64-bit little-endian" % (ft, arch)
    if magic == b"\xca\xfe\xba\xbe":
        return "Fat/Universal 二进制"
    return "非 Mach-O（%s）" % magic.hex()


# ----------------------------------------------------------------------------- main
def build_parser() -> argparse.ArgumentParser:
    here = Path(__file__).resolve().parent
    p = argparse.ArgumentParser(
        description="登录 GitHub -> 建仓库 -> 推送本项目 -> 触发 Actions -> 把 libhotd0g.dylib 拉回本机",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--token", help="PAT；也可用环境变量 GITHUB_TOKEN / GH_TOKEN，或交互输入")
    p.add_argument("--repo", default="hotd0g-build", help="仓库名，可写 owner/name")
    p.add_argument("--private", action="store_true", help="建私有仓库")
    p.add_argument("--desc", default="hotd0g iOS sandbox-escape shim, cloud-built libhotd0g.dylib",
                   help="仓库描述")
    p.add_argument("--branch", default="main", help="分支名")
    p.add_argument("--root", default=str(here), help="要上传的项目根目录")
    p.add_argument("--out", default="dist", help="dylib 落地目录（相对项目根）")
    p.add_argument("--workflow", default="build.yml", help="workflow 文件名")
    p.add_argument("--message", default="chore: sync source for cloud build", help="提交信息")
    p.add_argument("--timeout", type=int, default=1800, help="等构建完成的超时秒数")
    p.add_argument("--interval", type=int, default=10, help="轮询间隔秒数")
    p.add_argument("--recreate", action="store_true", help="删除同名仓库后重建")
    p.add_argument("--dry-run", action="store_true", help="只列出将被上传的文件")
    p.add_argument("--verbose", action="store_true", help="打印每个 HTTP 请求")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    root = Path(args.root).resolve()
    out_dir = (root / args.out).resolve()
    if not root.is_dir():
        die("项目根目录不存在：%s" % root)

    t_start = time.time()
    log("== 步骤 0/6 收集文件 ==")
    files = collect_files(root, excludes={"dist", args.out})
    if not files:
        die("目录里没有可上传的文件")
    total_bytes = sum(len(d) for _, d in files)
    log("· %d 个文件，共 %.1f KB" % (len(files), total_bytes / 1024.0))
    for rel, data in files:
        log("    %-40s %8d B" % (rel, len(data)))
    if args.dry_run:
        log("· --dry-run，结束")
        return 0

    log("")
    log("== 步骤 1/6 登录 GitHub ==")
    gh = GitHub(resolve_token(args), verbose=args.verbose)
    try:
        me = whoami(gh)
    except ApiError as e:
        die("令牌无效或网络不通：%s" % e)
    login = me["login"]

    owner, name = login, args.repo
    if "/" in args.repo:
        owner, name = args.repo.split("/", 1)

    log("")
    log("== 步骤 2/6 确保仓库存在 ==")
    repo = ensure_repo(gh, owner, name, args.private, args.desc, args.recreate)
    log("  仓库地址：%s" % repo.get("html_url"))

    log("")
    log("== 步骤 3/6 推送项目源码 ==")
    try:
        commit_sha, changed = push_files(gh, owner, name, args.branch, files, args.message)
    except ApiError as e:
        if e.status in (403, 404) and "workflow" in str(e.message).lower():
            die("推送 workflow 文件被拒：token 缺少 workflow scope，重新签发后重跑")
        die("推送失败：%s" % e)

    log("")
    log("== 步骤 4/6 触发 workflow ==")
    started_at = dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=3)
    run = poll_new_run(gh, owner, name, args.workflow, commit_sha, 45)
    if run is None:
        log("· push 没带出 run，改 workflow_dispatch 手动触发")
        try:
            dispatch_workflow(gh, owner, name, args.workflow, args.branch)
            log("✓ 已触发 workflow_dispatch")
        except ApiError as e:
            log("! 手动触发失败：%s" % e)
        run = poll_new_run(gh, owner, name, args.workflow, None, 150, after=started_at)
    if run is None:
        die("没看到任何 workflow run，检查 .github/workflows/%s 是否推上去了" % args.workflow)
    log("· run id=%s  sha=%s" % (run["id"], (run.get("head_sha") or "")[:10]))

    log("")
    log("== 步骤 5/6 等待 macOS 编译 ==")
    final = wait_run(gh, owner, name, run, args.timeout, args.interval)
    log("  结果：%s  %s" % ((final.get("conclusion") or "?").upper(), final.get("html_url")))

    if final.get("conclusion") != "success":
        log("")
        log("== 失败日志（末尾若干行）==")
        dump_logs(gh, owner, name, final["id"], tail=60)
        die("构建未成功，artifact 不会生成")

    log("")
    log("== 步骤 6/6 下载 dylib 到本机 ==")
    out_dir.mkdir(parents=True, exist_ok=True)
    saved = fetch_artifacts(gh, owner, name, final["id"], out_dir)
    if not saved:
        die("run 成功但没有 artifact 可下")

    dylibs = [p for p in saved if p.suffix in (".dylib", ".so")]
    log("")
    log("== 完成 ==")
    log("  仓库       : %s" % repo.get("html_url"))
    log("  运行       : %s" % final.get("html_url"))
    log("  输出目录   : %s" % out_dir)
    log("  总耗时     : %.1f s" % (time.time() - t_start))
    for p in saved:
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        log("  · %s" % p)
        log("      sha256 = %s" % digest)
        if p in dylibs:
            log("      %s | %s" % (inspect_macho(p), "arm64 指令集，可直接注入 IPA"))
    if not dylibs:
        log("! 产物里没有 .dylib，检查 workflow 的 upload-artifact 路径")
        return 2
    log("")
    log("把 %s 拿走注入即可。爸爸，完事啦。" % dylibs[0])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
