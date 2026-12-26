from __future__ import annotations

import base64
import json
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from abi.analyzers.artifact_inspector import inspect_artifact
from abi.analyzers.email_analyzer import analyze_email
from abi.analyzers.log_analyzer import analyze_logs
from abi.gui_ui import INDEX_HTML
from abi.parsers.email import parse_email_text
from abi.parsers.files import Artifact
from abi.parsers.logs import parse_log_text
from abi.reporting import build_report
from abi.sanitize import Sanitizer, sanitize_email_text, sanitize_log_text

MAX_UPLOAD_BYTES = 20 * 1024 * 1024


def _json_response(handler: BaseHTTPRequestHandler, status: int, payload: dict[str, Any]) -> None:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(body)


def _html_response(handler: BaseHTTPRequestHandler, html: str) -> None:
    body = html.encode("utf-8")
    handler.send_response(HTTPStatus.OK)
    handler.send_header("Content-Type", "text/html; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(body)


def _read_json(handler: BaseHTTPRequestHandler) -> dict[str, Any]:
    length = int(handler.headers.get("Content-Length", "0"))
    if length > MAX_UPLOAD_BYTES + 1024 * 1024:
        raise ValueError("Request too large")
    raw = handler.rfile.read(length) if length else b"{}"
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("JSON body must be an object")
    return data


def _load_input(data: dict[str, Any], *, binary: bool = False) -> tuple[str, str | bytes]:
    """Return (label, content)."""
    path = str(data.get("path") or "").strip()
    name = str(data.get("filename") or "").strip()
    content_b64 = data.get("content_base64")
    text = data.get("text")

    if path:
        p = Path(path)
        if not p.exists() or not p.is_file():
            raise FileNotFoundError(f"File not found: {path}")
        if binary:
            blob = p.read_bytes()
            if len(blob) > MAX_UPLOAD_BYTES:
                raise ValueError("File too large for local GUI (20 MB limit)")
            return str(p), blob
        txt = p.read_text(encoding="utf-8", errors="replace")
        return str(p), txt

    if content_b64 is not None:
        blob = base64.b64decode(str(content_b64), validate=False)
        if len(blob) > MAX_UPLOAD_BYTES:
            raise ValueError("Upload too large for local GUI (20 MB limit)")
        label = name or "uploaded-input"
        return label, blob if binary else blob.decode("utf-8", errors="replace")

    if text is not None:
        label = name or "pasted-input"
        txt = str(text)
        if len(txt.encode("utf-8", errors="replace")) > MAX_UPLOAD_BYTES:
            raise ValueError("Input too large for local GUI (20 MB limit)")
        return label, txt.encode("utf-8", errors="replace") if binary else txt

    raise ValueError("Provide a local file path, pasted text, or an uploaded file")


def _artifact_from_bytes(label: str, data: bytes) -> Artifact:
    import hashlib

    try:
        import blake3

        b3 = blake3.blake3(data).hexdigest()
    except Exception:
        b3 = ""
    return Artifact(
        path=label,
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        blake3=b3,
        data=data,
        truncated=False,
    )


def make_handler(samples_dir: Path | None = None):
    samples = samples_dir or (Path(__file__).resolve().parents[1] / "samples")

    class Handler(BaseHTTPRequestHandler):
        server_version = "ABI-GUI/0.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
            return

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path == "/" or parsed.path == "/index.html":
                return _html_response(self, INDEX_HTML)
            if parsed.path == "/api/samples":
                return _json_response(self, 200, {"samples": _list_samples(samples)})
            if parsed.path == "/api/sample":
                name = Path(parsed.query.replace("name=", "", 1)).name
                p = samples / name
                if not name or not p.exists() or not p.is_file():
                    return _json_response(self, 404, {"error": "Sample not found"})
                data = p.read_bytes()
                if len(data) > MAX_UPLOAD_BYTES:
                    return _json_response(self, 413, {"error": "Sample too large"})
                return _json_response(
                    self,
                    200,
                    {
                        "name": name,
                        "path": str(p),
                        "text": data.decode("utf-8", errors="replace"),
                    },
                )
            return _json_response(self, 404, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            try:
                data = _read_json(self)
            except Exception as exc:  # noqa: BLE001
                return _json_response(self, 400, {"error": f"Invalid request: {exc}"})

            try:
                if parsed.path == "/api/triage-log":
                    label, text = _load_input(data, binary=False)
                    fmt = str(data.get("log_format") or "auto")
                    events = parse_log_text(str(text), log_format=fmt, filename=label)
                    result = analyze_logs(
                        events,
                        failure_threshold=int(data.get("failure_threshold", 10)),
                        window_minutes=int(data.get("window_minutes", 5)),
                        otp_threshold=int(data.get("otp_threshold", 3)),
                        spraying_users_threshold=int(data.get("spraying_users_threshold", 5)),
                        high_freq_threshold=int(data.get("high_freq_threshold", 50)),
                        business_start=int(data.get("business_start", 7)),
                        business_end=int(data.get("business_end", 19)),
                        rapid_travel_minutes=int(data.get("rapid_travel_minutes", 120)),
                    )
                    report = build_report(label, "log", [result])
                    return _json_response(self, 200, {"report": report.to_dict(), "markdown": report.to_markdown()})

                if parsed.path == "/api/triage-email":
                    label, text = _load_input(data, binary=False)
                    msg = parse_email_text(str(text))
                    result = analyze_email(msg)
                    report = build_report(label, "email", [result])
                    return _json_response(self, 200, {"report": report.to_dict(), "markdown": report.to_markdown()})

                if parsed.path == "/api/triage-file":
                    label, blob = _load_input(data, binary=True)
                    artifact = _artifact_from_bytes(label, bytes(blob))
                    result = inspect_artifact(artifact, rules_path=None)
                    report = build_report(label, "artifact", [result])
                    return _json_response(self, 200, {"report": report.to_dict(), "markdown": report.to_markdown()})

                if parsed.path == "/api/sanitize":
                    kind = str(data.get("kind") or "log").lower()
                    if kind not in {"log", "email"}:
                        return _json_response(self, 400, {"error": "kind must be 'log' or 'email'"})
                    label, text = _load_input(data, binary=False)
                    sanitizer = Sanitizer(salt=str(data.get("salt") or "abi-sanitize"), redact_urls=not bool(data.get("keep_urls")), redact_names=not bool(data.get("keep_names")))
                    sanitized = sanitize_email_text(str(text), sanitizer=sanitizer) if kind == "email" else sanitize_log_text(str(text), filename=label, sanitizer=sanitizer)
                    return _json_response(self, 200, {"label": label, "kind": kind, "sanitized": sanitized})

                return _json_response(self, 404, {"error": "Not found"})
            except FileNotFoundError as exc:
                return _json_response(self, 404, {"error": str(exc)})
            except ValueError as exc:
                return _json_response(self, 400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                return _json_response(self, 500, {"error": f"Triage failed: {exc}"})

    return Handler


def _list_samples(samples_dir: Path) -> list[dict[str, str]]:
    if not samples_dir.exists():
        return []
    items = []
    for p in sorted(samples_dir.iterdir()):
        if p.is_file():
            kind = "email" if p.suffix.lower() == ".eml" else ("log" if p.suffix.lower() in {".json", ".csv", ".log"} else "file")
            items.append({"name": p.name, "path": str(p), "kind": kind})
    return items


def run_gui(host: str = "127.0.0.1", port: int = 8787, open_browser: bool = True) -> None:
    server = ThreadingHTTPServer((host, port), make_handler())
    url = f"http://{host}:{port}/"
    print(f"A.B.I. local GUI running at {url}")
    print("Local-only. No telemetry. Press Ctrl+C to stop.")
    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


_LEGACY_INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>A.B.I. - Automated Breach Investigator</title>
  <style>
    :root{--bg:#0b1a24;--line:#234657;--text:#ecf6f8;--muted:#9bb7c3;--accent:#2ec4b6;--shadow:0 10px 30px rgba(0,0,0,.25);--radius:16px;--mono:ui-monospace,SFMono-Regular,Consolas,monospace;--sans:"Segoe UI",Inter,Arial,sans-serif;}
    *{box-sizing:border-box} body{margin:0;font-family:var(--sans);color:var(--text);background:radial-gradient(1000px 500px at 10% -10%,#1a4a5e 0%,transparent 60%),linear-gradient(180deg,#08141c 0%,var(--bg) 100%);min-height:100vh}
    .wrap{max-width:1280px;margin:0 auto;padding:28px 20px 40px}.top{display:flex;gap:18px;justify-content:space-between;flex-wrap:wrap;margin-bottom:22px}
    .brand h1{margin:0;font-size:clamp(28px,4vw,40px)} .brand h1 span{color:var(--accent)} .brand p{margin:6px 0 0;color:var(--muted);max-width:760px;line-height:1.45}
    .pillbar{display:flex;gap:10px;flex-wrap:wrap}.pill{border:1px solid #2a5a6f;background:rgba(46,196,182,.08);color:#c9f3ee;padding:8px 12px;border-radius:999px;font-size:12px}
    .grid{display:grid;grid-template-columns:420px 1fr;gap:18px}@media (max-width:980px){.grid{grid-template-columns:1fr}}
    .card{background:linear-gradient(180deg,rgba(255,255,255,.03),rgba(255,255,255,.01));border:1px solid var(--line);border-radius:var(--radius);box-shadow:var(--shadow)}
    .hd{padding:16px 18px;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;gap:10px}.hd h2{margin:0;font-size:15px}.bd{padding:18px}
    label{display:block;font-size:12px;color:#cfe3ea;margin:0 0 6px;font-weight:600}.muted{color:var(--muted);font-size:12px;line-height:1.45}
    select,input[type="text"],textarea{width:100%;background:#0d2230;color:var(--text);border:1px solid #2a5265;border-radius:10px;padding:11px 12px;font:inherit}
    textarea{min-height:180px;resize:vertical;font-family:var(--mono);font-size:12px}.row{display:grid;grid-template-columns:1fr 1fr;gap:10px}.stack{display:flex;flex-direction:column;gap:14px}
    .tabs{display:flex;gap:8px;flex-wrap:wrap}.tab{padding:9px 12px;border-radius:10px;border:1px solid #2a5265;background:#0d2230;color:#d7eaef;cursor:pointer;font-size:13px;font-weight:600}
    .tab.active{background:rgba(46,196,182,.16);border-color:#3aa99c;color:#eafffd}.drop{border:1px dashed #3a6a7f;border-radius:12px;padding:14px;background:#0c202c;text-align:center}
    .btns{display:flex;gap:10px;flex-wrap:wrap;align-items:center} button{border:0;border-radius:10px;padding:11px 16px;font:inherit;font-weight:700;cursor:pointer}
    .primary{background:linear-gradient(180deg,#39d0c1,#22b8aa);color:#062225}.secondary{background:#183746;color:#e4f2f5;border:1px solid #2d5a6d} button:disabled{opacity:.6}
    .status{font-size:12px;color:var(--muted);min-height:18px}.status.err{color:#ffb0b7}.samples{display:flex;gap:8px;flex-wrap:wrap}
    .chip{font-size:11px;padding:7px 10px;border-radius:999px;background:#163545;border:1px solid #2a5a6f;color:#d8edf2;cursor:pointer}
    .report-empty{padding:40px 20px;text-align:center;color:var(--muted)}.report-empty .big{font-size:18px;color:#d8eaee;margin-bottom:8px}
    .sev{display:inline-flex;gap:8px;padding:8px 12px;border-radius:999px;font-weight:800;font-size:13px}.sev.Low{background:rgba(127,182,133,.14);color:#bfe3c2}.sev.Medium{background:rgba(244,184,96,.14);color:#ffd89a}.sev.High{background:rgba(255,138,91,.14);color:#ffbfaa}.sev.Critical{background:rgba(255,93,108,.14);color:#ffb4bc}
    .summary{line-height:1.6}.meta{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin-top:14px}@media (max-width:700px){.meta{grid-template-columns:repeat(2,1fr)}}
    .metric{background:#0f2632;border:1px solid #244a5a;border-radius:12px;padding:12px}.metric .k{font-size:11px;color:var(--muted);text-transform:uppercase}.metric .v{margin-top:6px;font-size:18px;font-weight:800}
    .section{margin-top:18px}.section h3{margin:0 0 10px;font-size:13px;color:#d8ecef} table{width:100%;border-collapse:collapse;font-size:12px} th,td{padding:9px 8px;border-bottom:1px solid #214253;vertical-align:top;text-align:left} th{color:#b9d4de;font-size:11px;text-transform:uppercase}
    .mono{font-family:var(--mono);font-size:11px}.badge{display:inline-block;padding:3px 8px;border-radius:999px;font-size:10px;font-weight:800}
    .b-Low{background:rgba(127,182,133,.18);color:#c5e8c8}.b-Medium{background:rgba(244,184,96,.18);color:#ffd89a}.b-High{background:rgba(255,138,91,.18);color:#ffc0ab}.b-Critical{background:rgba(255,93,108,.18);color:#ffb8c0}
    .empty{color:var(--muted);font-size:13px;padding:10px 0}.list{margin:0;padding-left:18px;line-height:1.6;font-size:13px}.footer{margin-top:18px;color:#89aab6;font-size:12px}.split{display:flex;gap:10px;align-items:center;justify-content:space-between;flex-wrap:wrap}.hidden{display:none !important}
    .banner{background:rgba(46,196,182,.08);border:1px solid #2a6a72;color:#d6f7f3;padding:10px 12px;border-radius:10px;font-size:12px;line-height:1.5}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="top"><div class="brand"><h1><span>A.B.I.</span> Automated Breach Investigator</h1><p>Local-first incident triage for Belizean SMEs and IT teams. Analyze logs, phishing emails, and suspicious files safely on your own machine - no uploads, no telemetry, no paid APIs.</p></div><div class="pillbar"><div class="pill">100% local</div><div class="pill">Static-only file analysis</div><div class="pill">Markdown + JSON reports</div></div></div>
    <div class="grid">
      <div class="card"><div class="hd"><h2>1. Choose Triage</h2><div class="muted" id="modeHint">Auth/web/firewall logs</div></div><div class="bd stack">
        <div><label for="mode">Triage type</label><select id="mode"><option value="log">Log triage (JSON / CSV / syslog / nginx)</option><option value="email">Email triage (.eml / raw headers)</option><option value="file">File triage (static-only artifact)</option></select></div>
        <div><div class="split" style="margin-bottom:8px"><label style="margin:0">Input</label><div class="samples" id="samples"></div></div><div class="tabs"><button class="tab active" data-tab="upload" type="button">Upload file</button><button class="tab" data-tab="paste" type="button">Paste text</button><button class="tab" data-tab="path" type="button">Local path</button></div></div>
        <div id="pane-upload" class="pane"><div class="drop" id="drop"><div style="font-weight:700;margin-bottom:4px">Drop a file here or choose one</div><div class="muted">Parsed locally. Files are never executed.</div><input id="fileInput" type="file" /><div class="muted" id="fileName" style="margin-top:8px"></div></div></div>
        <div id="pane-paste" class="pane hidden"><label for="pasteText">Paste log / email content</label><textarea id="pasteText" placeholder="Paste JSON/CSV/syslog lines or a raw .eml message here..."></textarea></div>
        <div id="pane-path" class="pane hidden"><label for="localPath">Local file path (on this machine)</label><input id="localPath" type="text" placeholder="C:/path/to/export.json or .eml" /></div>
        <div id="logOptions"><label>Log detection options</label><div class="row"><div><label for="failureThreshold">Failure threshold</label><input id="failureThreshold" type="text" value="10"></div><div><label for="windowMinutes">Window (minutes)</label><input id="windowMinutes" type="text" value="5"></div></div></div>
        <div class="banner">Safe by design: analysis runs on this computer only. No data is sent to the internet. Scanned files are never executed.</div>
        <div class="btns"><button class="primary" id="runBtn" type="button">Run Triage</button><button class="secondary" id="clearBtn" type="button">Clear</button><span class="status" id="status"></span></div>
      </div></div>
      <div class="card"><div class="hd"><h2>2. Incident Report</h2><div class="btns"><button class="secondary" id="dlJson" type="button" disabled>Download JSON</button><button class="secondary" id="dlMd" type="button" disabled>Download MD</button></div></div><div class="bd" id="report"><div class="report-empty"><div class="big">No report yet</div><div>Load a sample or your own file, then run triage.</div></div></div></div>
    </div>
    <div class="footer">A.B.I. local GUI - for first-response triage. Confirm findings before taking disruptive action.</div>
  </div>
<script>
const $ = (id) => document.getElementById(id);
let currentReport=null, currentMarkdown='', selectedFile=null;
const modeHints={log:'Auth/web/firewall logs',email:'Suspicious .eml / raw email',file:'Static file inspection (never executes)'};
function setStatus(msg,err=false){const s=$('status'); s.textContent=msg||''; s.className='status'+(err?' err':'');}
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function sevBadge(sev){const v=esc(sev||'Low'); return '<span class="badge b-'+v+'">'+v+'</span>';}
function activeTab(){return document.querySelector('.tab.active')?.dataset.tab||'upload';}
function setTab(name){document.querySelectorAll('.tab').forEach(t=>t.classList.toggle('active',t.dataset.tab===name));document.querySelectorAll('.pane').forEach(p=>p.classList.add('hidden'));$('pane-'+name).classList.remove('hidden');}
document.querySelectorAll('.tab').forEach(t=>t.addEventListener('click',()=>setTab(t.dataset.tab)));
$('mode').addEventListener('change',e=>{const m=e.target.value;$('modeHint').textContent=modeHints[m]||'';$('logOptions').classList.toggle('hidden',m!=='log');});
$('fileInput').addEventListener('change',e=>{selectedFile=e.target.files[0]||null;$('fileName').textContent=selectedFile?(selectedFile.name+' ('+selectedFile.size.toLocaleString()+' bytes)'):'';});
const drop=$('drop'); drop.addEventListener('dragover',e=>{e.preventDefault();}); drop.addEventListener('drop',e=>{e.preventDefault(); if(e.dataTransfer.files[0]){selectedFile=e.dataTransfer.files[0]; $('fileInput').files=e.dataTransfer.files; $('fileName').textContent=selectedFile.name+' ('+selectedFile.size.toLocaleString()+' bytes)';}});
async function loadSamples(){try{const r=await fetch('/api/samples'); const d=await r.json(); const box=$('samples'); box.innerHTML=''; (d.samples||[]).forEach(s=>{const b=document.createElement('button'); b.type='button'; b.className='chip'; b.textContent=s.name; b.onclick=()=>{$('localPath').value=s.path; setTab('path'); if(s.name.endsWith('.eml')) $('mode').value='email'; else if(s.name.match(/\\.(json|csv|log)$/)) $('mode').value='log'; else $('mode').value='file'; $('mode').dispatchEvent(new Event('change')); setStatus('Loaded sample: '+s.name);}; box.appendChild(b);});}catch(e){}}
function readFileAsBase64(file){return new Promise((res,rej)=>{const r=new FileReader(); r.onload=()=>res(String(r.result).split(',')[1]||''); r.onerror=()=>rej(r.error); r.readAsDataURL(file);});}
function readFileAsText(file){return new Promise((res,rej)=>{const r=new FileReader(); r.onload=()=>res(String(r.result)); r.onerror=()=>rej(r.error); r.readAsText(file);});}
async function buildPayload(){const mode=$('mode').value, tab=activeTab(); const p={log_format:'auto'}; if(mode==='log'){p.failure_threshold=parseInt($('failureThreshold').value||'10',10); p.window_minutes=parseInt($('windowMinutes').value||'5',10);} if(tab==='path'){const v=$('localPath').value.trim(); if(!v) throw new Error('Enter a local file path.'); p.path=v; return p;} if(tab==='paste'){const t=$('pasteText').value; if(!t.trim()) throw new Error('Paste some input first.'); p.text=t; p.filename=mode==='email'?'pasted.eml':'pasted.log'; return p;} if(!selectedFile) throw new Error('Choose a file (or use Paste/Local path).'); p.filename=selectedFile.name; if(mode==='file') p.content_base64=await readFileAsBase64(selectedFile); else p.text=await readFileAsText(selectedFile); return p;}
function renderReport(r){currentReport=r; $('dlJson').disabled=false; $('dlMd').disabled=false; const f=r.findings||[], iocs=r.iocs||[], tl=r.timeline||[]; const counts={Critical:0,High:0,Medium:0,Low:0}; f.forEach(x=>counts[x.severity]=(counts[x.severity]||0)+1); const stats=Object.entries(r.statistics||{}).slice(0,8);
 const statRows=stats.map(([k,v])=>'<tr><td>'+esc(k)+'</td><td class="mono">'+esc(typeof v==='object'?JSON.stringify(v):v)+'</td></tr>').join('');
 const findingRows=f.map(x=>'<tr><td>'+sevBadge(x.severity)+'</td><td><div style="font-weight:700;margin-bottom:4px">'+esc(x.title)+'</div><div class="muted">'+esc(x.description||'')+'</div></td><td class="muted"><div class="mono" style="margin-bottom:6px">'+esc(x.evidence&&Object.keys(x.evidence).length?JSON.stringify(x.evidence):'')+'</div><div>'+esc(x.recommendation||'')+'</div></td></tr>').join('');
 const iocRows=iocs.slice(0,200).map(i=>'<tr><td>'+esc(i.type)+'</td><td class="mono">'+esc(i.value)+'</td><td>'+esc(i.context||'')+'</td><td>'+sevBadge(i.severity)+'</td></tr>').join('');
 const tlRows=tl.slice(0,200).map(e=>'<tr><td class="mono">'+esc(e.timestamp||'')+'</td><td class="mono">'+esc(e.actor||'')+'</td><td>'+esc(e.action||'')+'</td><td>'+esc(e.outcome||'')+'</td><td>'+esc(e.detail||'')+'</td></tr>').join('');
 const steps=(r.recommended_next_steps||[]).map(s=>'<li>'+esc(s)+'</li>').join('');
 $('report').innerHTML = '<div class="split"><div><div class="sev '+esc(r.severity||'Low')+'">'+esc(r.severity||'Low')+' severity <span style="opacity:.85;font-weight:700">('+esc(r.severity_score)+'/100)</span></div><div class="muted" style="margin-top:8px">Target: <span class="mono">'+esc(r.target)+'</span> &middot; '+esc(r.analysis_type)+' &middot; '+esc(r.generated_at)+'</div></div><div class="muted">Findings: '+f.length+' &middot; IOCs: '+iocs.length+' &middot; Timeline: '+tl.length+'</div></div>'
 + '<div class="meta"><div class="metric"><div class="k">Critical</div><div class="v" style="color:#ffb4bc">'+(counts.Critical||0)+'</div></div><div class="metric"><div class="k">High</div><div class="v" style="color:#ffc0ab">'+(counts.High||0)+'</div></div><div class="metric"><div class="k">Medium</div><div class="v" style="color:#ffd89a">'+(counts.Medium||0)+'</div></div><div class="metric"><div class="k">Low</div><div class="v" style="color:#c5e8c8">'+(counts.Low||0)+'</div></div></div>'
 + '<div class="section"><h3>Executive summary</h3><div class="summary">'+esc(r.executive_summary||'No summary.')+'</div></div>'
 + '<div class="section"><h3>Key statistics</h3>'+(stats.length?'<table><thead><tr><th>Metric</th><th>Value</th></tr></thead><tbody>'+statRows+'</tbody></table>':'<div class="empty">No statistics.</div>')+'</div>'
 + '<div class="section"><h3>Findings ('+f.length+')</h3>'+(f.length?'<table><thead><tr><th>Severity</th><th>Finding</th><th>Evidence / Recommendation</th></tr></thead><tbody>'+findingRows+'</tbody></table>':'<div class="empty">No findings flagged.</div>')+'</div>'
 + '<div class="section"><h3>Extracted IOCs ('+iocs.length+')</h3>'+(iocs.length?'<table><thead><tr><th>Type</th><th>Indicator</th><th>Context</th><th>Severity</th></tr></thead><tbody>'+iocRows+'</tbody></table>'+(iocs.length>200?'<div class="muted" style="margin-top:8px">Showing first 200 IOCs; download JSON for full list.</div>':''):'<div class="empty">No IOCs extracted.</div>')+'</div>'
 + '<div class="section"><h3>Timeline ('+tl.length+')</h3>'+(tl.length?'<table><thead><tr><th>Timestamp</th><th>Actor</th><th>Action</th><th>Outcome</th><th>Detail</th></tr></thead><tbody>'+tlRows+'</tbody></table>'+(tl.length>200?'<div class="muted" style="margin-top:8px">Showing first 200 events; download JSON for full timeline.</div>':''):'<div class="empty">No timeline events.</div>')+'</div>'
 + '<div class="section"><h3>Recommended next steps</h3>'+((r.recommended_next_steps||[]).length?'<ol class="list">'+steps+'</ol>':'<div class="empty">No next steps.</div>')+'</div>';}
async function run(){const btn=$('runBtn'); btn.disabled=true; setStatus('Running local triage...'); try{const payload=await buildPayload(); const mode=$('mode').value; const res=await fetch('/api/triage-'+mode,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)}); const data=await res.json(); if(!res.ok) throw new Error(data.error||('Request failed ('+res.status+')')); currentMarkdown=data.markdown||''; renderReport(data.report); setStatus('Done. Severity: '+data.report.severity+' ('+data.report.severity_score+'/100).'); }catch(e){ setStatus(e.message||String(e), true);} finally{ btn.disabled=false; }}
function download(name, content, type){const blob=new Blob([content],{type}); const a=document.createElement('a'); a.href=URL.createObjectURL(blob); a.download=name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(()=>URL.revokeObjectURL(a.href),500);} 
$('runBtn').addEventListener('click', run);
$('clearBtn').addEventListener('click', ()=>{selectedFile=null; $('fileInput').value=''; $('fileName').textContent=''; $('pasteText').value=''; $('localPath').value=''; currentReport=null; currentMarkdown=''; $('dlJson').disabled=true; $('dlMd').disabled=true; $('report').innerHTML='<div class="report-empty"><div class="big">No report yet</div><div>Load a sample or your own file, then run triage.</div></div>'; setStatus('Cleared.');});
$('dlJson').addEventListener('click', ()=>{ if(currentReport) download((currentReport.analysis_type||'abi')+'-report.json', JSON.stringify(currentReport,null,2), 'application/json'); });
$('dlMd').addEventListener('click', ()=>{ if(currentMarkdown) download((currentReport?.analysis_type||'abi')+'-report.md', currentMarkdown, 'text/markdown'); });
loadSamples();
</script>
</body>
</html>"""
