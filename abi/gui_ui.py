INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>A.B.I. - Automated Breach Investigator</title>
  <style>
    :root{
      --bg:#0a141a; --bg-elev:#101d26; --bg-elev-2:#14242f; --bg-inset:#0c1820;
      --line:#25404d; --line-strong:#356173;
      --text:#edf6f8; --muted:#9bb4bf; --muted-2:#7f99a5;
      --accent:#33c7b5; --accent-soft:rgba(51,199,181,.12); --accent-line:rgba(51,199,181,.35);
      --danger:#ff7a85; --warn:#f2bf6a; --ok:#86c98f;
      --shadow:0 8px 24px rgba(0,0,0,.22);
      --radius:14px; --radius-sm:10px;
      --mono:ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",monospace;
      --sans:"Aptos","Segoe UI Variable","Segoe UI",system-ui,-apple-system,sans-serif;
    }
    *{box-sizing:border-box}
    html{color-scheme:dark}
    body{margin:0;font-family:var(--sans);color:var(--text);background:
      radial-gradient(900px 420px at 12% -10%, rgba(42,120,136,.22), transparent 60%),
      linear-gradient(180deg,#071116 0%, var(--bg) 100%);
      min-height:100vh; line-height:1.4;}
    body::before{content:"";position:fixed;inset:0;pointer-events:none;opacity:.035;background-image:linear-gradient(rgba(255,255,255,.08) 1px, transparent 1px),linear-gradient(90deg,rgba(255,255,255,.08) 1px, transparent 1px);background-size:32px 32px;}
    .wrap{max-width:1360px;margin:0 auto;padding:28px 20px 40px;position:relative}
    .top{display:flex;gap:20px;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;margin-bottom:22px;padding-bottom:18px;border-bottom:1px solid var(--line)}
    .brand{max-width:820px}
    .eyeline{display:inline-flex;align-items:center;gap:8px;font-size:11px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;color:#9fded5;margin-bottom:10px}
    .eyeline::before{content:"";width:8px;height:8px;border-radius:50%;background:var(--accent);box-shadow:0 0 0 4px rgba(51,199,181,.12)}
    .brand h1{margin:0;font-size:clamp(28px,4.2vw,42px);line-height:1.05;letter-spacing:-0.02em;font-weight:750}
    .brand h1 span{color:var(--accent)}
    .brand p{margin:10px 0 0;color:var(--muted);max-width:760px;line-height:1.65;font-size:14px}
    .pillbar{display:flex;gap:8px;flex-wrap:wrap;padding-top:6px}
    .pill{border:1px solid #2a5663;background:rgba(51,199,181,.07);color:#ccefeb;padding:7px 11px;border-radius:999px;font-size:11px;font-weight:600;letter-spacing:.01em}
    .grid{display:grid;grid-template-columns:minmax(340px,440px) minmax(0,1fr);gap:18px;align-items:start}
    @media (max-width:1040px){.grid{grid-template-columns:1fr}}
    .card{background:linear-gradient(180deg,rgba(255,255,255,.025),rgba(255,255,255,.01));border:1px solid var(--line);border-radius:var(--radius);box-shadow:var(--shadow);min-width:0}
    .hd{padding:16px 18px;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
    .hd h2{margin:0;font-size:14px;font-weight:700;letter-spacing:.01em;color:#f2f8fa}
    .hd .sub{color:var(--muted);font-size:12px}
    .bd{padding:18px}
    .stack{display:flex;flex-direction:column;gap:16px}
    label{display:block;font-size:12px;color:#d6e8ec;margin:0 0 7px;font-weight:600}
    .label-row{display:flex;justify-content:space-between;gap:10px;align-items:baseline;margin-bottom:7px}
    .label-row label{margin:0}
    .muted{color:var(--muted);font-size:12px;line-height:1.55}
    select,input[type="text"],textarea{
      width:100%;background:var(--bg-inset);color:var(--text);border:1px solid #2b4f5e;border-radius:10px;
      padding:11px 12px;font:inherit;font-size:13px;min-height:44px;transition:border-color .15s ease, box-shadow .15s ease, background-color .15s ease;
    }
    select{cursor:pointer;padding-right:36px;background-image:linear-gradient(45deg,transparent 50%,#9fc7d1 50%),linear-gradient(135deg,#9fc7d1 50%,transparent 50%);background-position:calc(100% - 18px) 18px,calc(100% - 12px) 18px;background-size:6px 6px,6px 6px;background-repeat:no-repeat;appearance:none}
    textarea{min-height:180px;resize:vertical;font-family:var(--mono);font-size:12px;line-height:1.6}
    input::placeholder,textarea::placeholder{color:#6f8a95}
    input:hover,select:hover,textarea:hover{border-color:#3c6a7b}
    input:focus,select:focus,textarea:focus,button:focus-visible,.tab:focus-visible,.chip:focus-visible{outline:2px solid rgba(51,199,181,.35);outline-offset:1px;border-color:#4aa89b}
    .field-hint{margin-top:7px;color:var(--muted);font-size:12px;line-height:1.55}
    .row{display:grid;grid-template-columns:1fr 1fr;gap:12px}
    @media (max-width:560px){.row{grid-template-columns:1fr}}
    .tabs{display:flex;gap:8px;flex-wrap:wrap}
    .tab{padding:10px 12px;border-radius:10px;border:1px solid #2a4e5d;background:#0f1e27;color:#d4e7ec;cursor:pointer;font-size:12px;font-weight:700;min-height:40px;transition:all .15s ease}
    .tab:hover{border-color:#3d7082;background:#132732}
    .tab.active{background:var(--accent-soft);border-color:#3ea99a;color:#eafffc;box-shadow:inset 0 0 0 1px rgba(51,199,181,.12)}
    .drop{border:1px dashed #3a6879;border-radius:12px;padding:18px;background:#0c1a22;text-align:left;transition:border-color .15s ease, background-color .15s ease}
    .drop.drag{border-color:var(--accent);background:#102630}
    .drop strong{display:block;font-size:13px;margin-bottom:4px;color:#edf7f9}
    .drop input[type="file"]{margin-top:12px;padding:8px 0;border:0;min-height:auto;background:transparent;color:var(--muted)}
    .file-name{margin-top:10px;font-size:12px;color:#b9d5dd;min-height:18px;word-break:break-word}
    .btns{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
    button{border:0;border-radius:10px;padding:11px 16px;font:inherit;font-size:13px;font-weight:700;cursor:pointer;min-height:42px;transition:filter .15s ease, background-color .15s ease, border-color .15s ease}
    .primary{background:linear-gradient(180deg,#42d3c2,#28b8a8);color:#062321;box-shadow:0 2px 10px rgba(40,184,168,.18)}
    .primary:hover{filter:brightness(1.05)}
    .secondary{background:#17323f;color:#e6f2f5;border:1px solid #2f5b6c}
    .secondary:hover{background:#1d3f4f;border-color:#3f7488}
    button:disabled{opacity:.55;cursor:not-allowed;box-shadow:none}
    .status{font-size:12px;color:var(--muted);min-height:18px;line-height:1.5}
    .status.err{color:#ffb3ba}
    .samples{display:flex;gap:8px;flex-wrap:wrap}
    .chip{font-size:11px;padding:7px 10px;border-radius:999px;background:#152c38;border:1px solid #2b5667;color:#d7ebf0;cursor:pointer;font-weight:600}
    .chip:hover{border-color:#4ba999;color:#f1fbfa}
    .report-empty{padding:44px 20px;text-align:center;color:var(--muted);max-width:560px;margin:0 auto}
    .report-empty .big{font-size:18px;color:#e6f2f4;margin-bottom:8px;font-weight:700;letter-spacing:-0.01em}
    .report-empty p{margin:0;line-height:1.7;font-size:13px}
    .sev{display:inline-flex;align-items:center;gap:8px;padding:8px 12px;border-radius:999px;font-weight:800;font-size:12px;letter-spacing:.01em}
    .sev.Low{background:rgba(134,201,143,.14);color:#c6e9ca;border:1px solid rgba(134,201,143,.28)}
    .sev.Medium{background:rgba(242,191,106,.14);color:#ffdca0;border:1px solid rgba(242,191,106,.28)}
    .sev.High{background:rgba(255,138,91,.14);color:#ffc4b2;border:1px solid rgba(255,138,91,.28)}
    .sev.Critical{background:rgba(255,122,133,.14);color:#ffbcc3;border:1px solid rgba(255,122,133,.28)}
    .summary{line-height:1.75;color:#e5f0f3;font-size:14px;max-width:78ch}
    .meta{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin-top:16px}
    @media (max-width:700px){.meta{grid-template-columns:repeat(2,1fr)}}
    .metric{background:#0f2029;border:1px solid #244654;border-radius:12px;padding:12px 13px}
    .metric .k{font-size:10px;color:var(--muted);text-transform:uppercase;letter-spacing:.08em;font-weight:700}
    .metric .v{margin-top:7px;font-size:22px;font-weight:800;line-height:1}
    .section{margin-top:22px;padding-top:18px;border-top:1px solid #1f3a46}
    .section:first-of-type{margin-top:20px}
    .section h3{margin:0 0 12px;font-size:12px;color:#dcecef;letter-spacing:.06em;text-transform:uppercase;font-weight:750}
    table{width:100%;border-collapse:collapse;font-size:12px}
    th,td{padding:10px 8px;border-bottom:1px solid #203b47;vertical-align:top;text-align:left}
    th{color:#aec8d1;font-size:10px;text-transform:uppercase;letter-spacing:.07em;font-weight:750;background:rgba(255,255,255,.01)}
    td{color:#e3eff2;word-break:break-word;line-height:1.55}
    .mono{font-family:var(--mono);font-size:11px}
    .badge{display:inline-block;padding:4px 8px;border-radius:999px;font-size:10px;font-weight:800;letter-spacing:.02em}
    .b-Low{background:rgba(134,201,143,.18);color:#cceccc}.b-Medium{background:rgba(242,191,106,.18);color:#ffdfa8}
    .b-High{background:rgba(255,138,91,.18);color:#ffc8b8}.b-Critical{background:rgba(255,122,133,.18);color:#ffc0c7}
    .empty{color:var(--muted);font-size:13px;padding:8px 0}
    .list{margin:0;padding-left:18px;color:#e1edef;line-height:1.75;font-size:13px}
    .list li+li{margin-top:6px}
    .footer{margin-top:20px;color:#84a2ae;font-size:12px;line-height:1.6;padding:0 2px}
    .split{display:flex;gap:10px;align-items:center;justify-content:space-between;flex-wrap:wrap}
    .hidden{display:none !important}
    .banner{background:rgba(51,199,181,.07);border:1px solid #2b666e;color:#d3f2ee;padding:12px 13px;border-radius:10px;font-size:12px;line-height:1.65}
    .banner strong{color:#effcfb}
    .checkline{display:flex;gap:10px;align-items:center;color:#d6e8ec;font-size:12px;font-weight:600}
    .checkline input[type="checkbox"]{width:16px;height:16px;min-height:16px;accent-color:#35c7b5}
    .table-wrap{overflow:auto;border:1px solid #203b47;border-radius:10px;background:#0d1c24}
    .table-wrap table{min-width:520px}
    .table-wrap th:first-child,.table-wrap td:first-child{padding-left:12px}
    .table-wrap th:last-child,.table-wrap td:last-child{padding-right:12px}
    .result-meta{color:var(--muted);font-size:12px;line-height:1.6}
    .result-meta .mono{color:#cfe3e8}
    @media (max-width:640px){.wrap{padding:20px 14px 28px}.hd,.bd{padding:16px}.btns{flex-direction:column;align-items:stretch}.btns button{width:100%}}
    @media (prefers-reduced-motion: reduce){*{transition:none !important}}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="top">
      <div class="brand">
        <div class="eyeline">Local-first incident triage</div>
        <h1><span>A.B.I.</span> Automated Breach Investigator</h1>
        <p>Triage logs, suspicious emails, and files on your own machine. Built for small IT teams that need fast, defensible first-response answers without sending evidence to a cloud service.</p>
      </div>
      <div class="pillbar">
        <div class="pill">100% local</div>
        <div class="pill">Static file analysis only</div>
        <div class="pill">Markdown + JSON reports</div>
      </div>
    </div>

    <div class="grid">
      <div class="card">
        <div class="hd">
          <h2>1. Select action &amp; input</h2>
          <div class="sub" id="modeHint">Auth/web/firewall logs</div>
        </div>
        <div class="bd stack">
          <div>
            <label for="mode">Action</label>
            <select id="mode">
              <option value="log">Log triage (JSON / CSV / syslog / nginx)</option>
              <option value="email">Email triage (.eml / raw headers)</option>
              <option value="file">File triage (static-only artifact)</option>
              <option value="sanitize-log">Sanitize log (redact PII before sharing)</option>
              <option value="sanitize-email">Sanitize email (redact PII before sharing)</option>
            </select>
            <div class="field-hint" id="modeHelp">Parse auth, web, or firewall events and flag suspicious patterns.</div>
          </div>

          <div>
            <div class="label-row">
              <label>Input source</label>
              <div class="samples" id="samples"></div>
            </div>
            <div class="tabs" role="tablist" aria-label="Input source">
              <button class="tab active" data-tab="upload" type="button" role="tab" aria-selected="true">Upload file</button>
              <button class="tab" data-tab="paste" type="button" role="tab" aria-selected="false">Paste text</button>
              <button class="tab" data-tab="path" type="button" role="tab" aria-selected="false">Local path</button>
            </div>
          </div>

          <div id="pane-upload" class="pane">
            <div class="drop" id="drop">
              <strong>Drop a file here or choose one</strong>
              <div class="muted">The file is processed locally by this A.B.I. instance. Files are never executed.</div>
              <input id="fileInput" type="file" />
              <div class="file-name" id="fileName">No file selected.</div>
            </div>
          </div>

          <div id="pane-paste" class="pane hidden">
            <label for="pasteText">Paste log / email content</label>
            <textarea id="pasteText" placeholder="Paste JSON, CSV, syslog lines, or a raw .eml message here..."></textarea>
          </div>

          <div id="pane-path" class="pane hidden">
            <label for="localPath">Local file path (on this machine)</label>
            <input id="localPath" type="text" placeholder="C:/cases/export.json or C:/cases/message.eml" />
            <div class="field-hint">Use this for exports already saved on disk.</div>
          </div>

          <div id="logOptions">
            <label>Log detection options</label>
            <div class="row">
              <div>
                <label for="failureThreshold">Failure threshold</label>
                <input id="failureThreshold" type="text" value="10" inputmode="numeric" />
              </div>
              <div>
                <label for="windowMinutes">Window (minutes)</label>
                <input id="windowMinutes" type="text" value="5" inputmode="numeric" />
              </div>
            </div>
            <div class="field-hint">Used for brute-force and burst detection. Defaults work for most first-pass triage.</div>
          </div>

          <div id="sanitizeOptions" class="hidden">
            <label>Sanitization options</label>
            <div class="row">
              <div>
                <label for="salt">Salt (deterministic)</label>
                <input id="salt" type="text" value="abi-sanitize" />
              </div>
              <div style="display:flex;gap:16px;align-items:flex-end;padding-bottom:10px;flex-wrap:wrap">
                <label class="checkline"><input id="keepUrls" type="checkbox" /> Keep URLs</label>
                <label class="checkline"><input id="keepNames" type="checkbox" /> Keep names</label>
              </div>
            </div>
            <div class="field-hint">Redacts IPs, emails, hosts, and message IDs locally before sharing. Review output before sending it anywhere.</div>
          </div>

          <div class="banner"><strong>Safe by design.</strong> Analysis runs on this computer only. No telemetry. No cloud upload. Scanned files are never executed.</div>

          <div class="btns">
            <button class="primary" id="runBtn" type="button">Run triage</button>
            <button class="secondary" id="clearBtn" type="button">Clear</button>
            <span class="status" id="status" aria-live="polite"></span>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="hd">
          <h2>2. Result</h2>
          <div class="btns">
            <button class="secondary" id="dlJson" type="button" disabled>Download JSON</button>
            <button class="secondary" id="dlMd" type="button" disabled>Download MD</button>
            <button class="secondary hidden" id="dlSan" type="button">Download sanitized</button>
          </div>
        </div>
        <div class="bd" id="report">
          <div class="report-empty">
            <div class="big">No result yet</div>
            <p>Select an action, provide an input, then run. Triage results include severity, findings, IOCs, timeline, and next steps. Sanitization returns redacted text you can review and download.</p>
          </div>
        </div>
      </div>
    </div>

    <div class="footer">A.B.I. local GUI. Confirm findings against source systems before taking disruptive action.</div>
  </div>
<script>
const $ = (id) => document.getElementById(id);
let currentReport=null, currentMarkdown='', selectedFile=null, currentSanitized='', currentSanitizedName='sanitized.txt';
const modeHints={log:'Auth/web/firewall logs',email:'Suspicious .eml / raw email',file:'Static file inspection (never executes)','sanitize-log':'Redact PII from logs','sanitize-email':'Redact PII from email'};
const modeHelp={log:'Parse auth, web, or firewall events and flag suspicious patterns.',email:'Analyze headers/body for phishing indicators, spoofing, and risky links.',file:'Inspect a file statically (hashes, strings, entropy). The file is never executed.','sanitize-log':'Create a redacted copy of a log for safe sharing or test fixtures.','sanitize-email':'Create a redacted copy of an email for safe sharing or test fixtures.'};
function setStatus(msg,err=false){const s=$('status'); s.textContent=msg||''; s.className='status'+(err?' err':'');}
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function sevBadge(sev){const v=esc(sev||'Low'); return '<span class="badge b-'+v+'">'+v+'</span>';}
function activeTab(){const el=document.querySelector('.tab.active'); return el?el.dataset.tab:'upload';}
function setTab(name){document.querySelectorAll('.tab').forEach(t=>{const on=t.dataset.tab===name; t.classList.toggle('active',on); t.setAttribute('aria-selected', on?'true':'false');});document.querySelectorAll('.pane').forEach(p=>p.classList.add('hidden'));document.getElementById('pane-'+name).classList.remove('hidden');}
function updateModeUi(){const m=$('mode').value; $('modeHint').textContent=modeHints[m]||''; $('modeHelp').textContent=modeHelp[m]||''; $('logOptions').classList.toggle('hidden',m!=='log'); $('sanitizeOptions').classList.toggle('hidden',!m.startsWith('sanitize-')); $('runBtn').textContent = m.startsWith('sanitize-') ? 'Run sanitization' : 'Run triage';}
document.querySelectorAll('.tab').forEach(t=>t.addEventListener('click',()=>setTab(t.dataset.tab)));
$('mode').addEventListener('change',updateModeUi);
$('fileInput').addEventListener('change',e=>{selectedFile=e.target.files[0]||null;$('fileName').textContent=selectedFile?(selectedFile.name+' ('+selectedFile.size.toLocaleString()+' bytes)'):'No file selected.';});
const drop=$('drop'); drop.addEventListener('dragover',e=>{e.preventDefault(); drop.classList.add('drag');}); drop.addEventListener('dragleave',()=>drop.classList.remove('drag')); drop.addEventListener('drop',e=>{e.preventDefault(); drop.classList.remove('drag'); if(e.dataTransfer.files[0]){selectedFile=e.dataTransfer.files[0]; $('fileInput').files=e.dataTransfer.files; $('fileName').textContent=selectedFile.name+' ('+selectedFile.size.toLocaleString()+' bytes)';}});
async function loadSamples(){try{const r=await fetch('/api/samples'); const d=await r.json(); const box=$('samples'); box.innerHTML=''; (d.samples||[]).forEach(s=>{const b=document.createElement('button'); b.type='button'; b.className='chip'; b.textContent=s.name; b.title='Load sample path'; b.onclick=()=>{$('localPath').value=s.path; setTab('path'); if(s.name.endsWith('.eml')) $('mode').value='email'; else if(/\\.(json|csv|log)$/i.test(s.name)) $('mode').value='log'; else $('mode').value='file'; updateModeUi(); setStatus('Loaded sample: '+s.name);}; box.appendChild(b);});}catch(e){}}
function readFileAsBase64(file){return new Promise((res,rej)=>{const r=new FileReader(); r.onload=()=>res(String(r.result).split(',')[1]||''); r.onerror=()=>rej(r.error); r.readAsDataURL(file);});}
function readFileAsText(file){return new Promise((res,rej)=>{const r=new FileReader(); r.onload=()=>res(String(r.result)); r.onerror=()=>rej(r.error); r.readAsText(file);});}
async function buildPayload(){const mode=$('mode').value, tab=activeTab(); const p={log_format:'auto'}; if(mode==='log'){p.failure_threshold=parseInt($('failureThreshold').value||'10',10); p.window_minutes=parseInt($('windowMinutes').value||'5',10);} if(mode.startsWith('sanitize-')){p.kind=mode==='sanitize-email'?'email':'log'; p.salt=$('salt').value||'abi-sanitize'; p.keep_urls=$('keepUrls').checked; p.keep_names=$('keepNames').checked;} if(tab==='path'){const v=$('localPath').value.trim(); if(!v) throw new Error('Enter a local file path.'); p.path=v; return p;} if(tab==='paste'){const t=$('pasteText').value; if(!t.trim()) throw new Error('Paste some input first.'); p.text=t; p.filename=(mode==='email'||mode==='sanitize-email')?'pasted.eml':'pasted.log'; return p;} if(!selectedFile) throw new Error('Choose a file, or use Paste text / Local path.'); p.filename=selectedFile.name; const binary = mode==='file'; if(binary) p.content_base64=await readFileAsBase64(selectedFile); else p.text=await readFileAsText(selectedFile); return p;}
function renderReport(r){currentReport=r; $('dlJson').disabled=false; $('dlMd').disabled=false; const f=r.findings||[], iocs=r.iocs||[], tl=r.timeline||[]; const counts={Critical:0,High:0,Medium:0,Low:0}; f.forEach(x=>counts[x.severity]=(counts[x.severity]||0)+1); const stats=Object.entries(r.statistics||{}).slice(0,8);
 const statRows=stats.map(([k,v])=>'<tr><td>'+esc(k)+'</td><td class="mono">'+esc(typeof v==='object'?JSON.stringify(v):v)+'</td></tr>').join('');
 const findingRows=f.map(x=>'<tr><td>'+sevBadge(x.severity)+'</td><td><div style="font-weight:700;margin-bottom:4px">'+esc(x.title)+'</div><div class="muted">'+esc(x.description||'')+'</div></td><td class="muted"><div class="mono" style="margin-bottom:6px">'+esc(x.evidence&&Object.keys(x.evidence).length?JSON.stringify(x.evidence):'')+'</div><div>'+esc(x.recommendation||'')+'</div></td></tr>').join('');
 const iocRows=iocs.slice(0,200).map(i=>'<tr><td>'+esc(i.type)+'</td><td class="mono">'+esc(i.value)+'</td><td>'+esc(i.context||'')+'</td><td>'+sevBadge(i.severity)+'</td></tr>').join('');
 const tlRows=tl.slice(0,200).map(e=>'<tr><td class="mono">'+esc(e.timestamp||'')+'</td><td class="mono">'+esc(e.actor||'')+'</td><td>'+esc(e.action||'')+'</td><td>'+esc(e.outcome||'')+'</td><td>'+esc(e.detail||'')+'</td></tr>').join('');
 const steps=(r.recommended_next_steps||[]).map(s=>'<li>'+esc(s)+'</li>').join('');
 $('report').innerHTML = '<div class="split"><div><div class="sev '+esc(r.severity||'Low')+'">'+esc(r.severity||'Low')+' severity <span style="opacity:.85;font-weight:700">('+esc(r.severity_score)+'/100)</span></div><div class="result-meta" style="margin-top:8px">Target: <span class="mono">'+esc(r.target)+'</span><br>'+esc(r.analysis_type)+' &middot; '+esc(r.generated_at)+'</div></div><div class="result-meta">Findings: <strong>'+f.length+'</strong> &middot; IOCs: <strong>'+iocs.length+'</strong> &middot; Timeline: <strong>'+tl.length+'</strong></div></div>'
 + '<div class="meta"><div class="metric"><div class="k">Critical</div><div class="v" style="color:#ffbcc3">'+(counts.Critical||0)+'</div></div><div class="metric"><div class="k">High</div><div class="v" style="color:#ffc4b2">'+(counts.High||0)+'</div></div><div class="metric"><div class="k">Medium</div><div class="v" style="color:#ffdca0">'+(counts.Medium||0)+'</div></div><div class="metric"><div class="k">Low</div><div class="v" style="color:#cceccc">'+(counts.Low||0)+'</div></div></div>'
 + '<div class="section"><h3>Executive summary</h3><div class="summary">'+esc(r.executive_summary||'No summary.')+'</div></div>'
 + '<div class="section"><h3>Key statistics</h3>'+(stats.length?'<div class="table-wrap"><table><thead><tr><th>Metric</th><th>Value</th></tr></thead><tbody>'+statRows+'</tbody></table></div>':'<div class="empty">No statistics.</div>')+'</div>'
 + '<div class="section"><h3>Findings ('+f.length+')</h3>'+(f.length?'<div class="table-wrap"><table><thead><tr><th>Severity</th><th>Finding</th><th>Evidence / Recommendation</th></tr></thead><tbody>'+findingRows+'</tbody></table></div>':'<div class="empty">No findings flagged.</div>')+'</div>'
 + '<div class="section"><h3>Extracted IOCs ('+iocs.length+')</h3>'+(iocs.length?'<div class="table-wrap"><table><thead><tr><th>Type</th><th>Indicator</th><th>Context</th><th>Severity</th></tr></thead><tbody>'+iocRows+'</tbody></table></div>'+(iocs.length>200?'<div class="muted" style="margin-top:8px">Showing first 200 IOCs; download JSON for full list.</div>':''):'<div class="empty">No IOCs extracted.</div>')+'</div>'
 + '<div class="section"><h3>Timeline ('+tl.length+')</h3>'+(tl.length?'<div class="table-wrap"><table><thead><tr><th>Timestamp</th><th>Actor</th><th>Action</th><th>Outcome</th><th>Detail</th></tr></thead><tbody>'+tlRows+'</tbody></table></div>'+(tl.length>200?'<div class="muted" style="margin-top:8px">Showing first 200 events; download JSON for full timeline.</div>':''):'<div class="empty">No timeline events.</div>')+'</div>'
 + '<div class="section"><h3>Recommended next steps</h3>'+((r.recommended_next_steps||[]).length?'<ol class="list">'+steps+'</ol>':'<div class="empty">No next steps.</div>')+'</div>';}
function renderSanitized(label, kind, text){currentSanitized=text; currentSanitizedName=(label||'sanitized').replace(/[^A-Za-z0-9._-]+/g,'_')+'.sanitized.'+(kind==='email'?'eml':'txt'); $('dlSan').classList.remove('hidden'); $('dlSan').disabled=false; $('dlJson').disabled=true; $('dlMd').disabled=true; currentReport=null; currentMarkdown=''; $('report').innerHTML = '<div class="split"><div><div class="sev Low">Sanitized ('+esc(kind)+')</div><div class="result-meta" style="margin-top:8px">Source: <span class="mono">'+esc(label)+'</span></div></div><div class="result-meta">PII redaction applied locally. Review before sharing.</div></div><div class="section"><h3>Sanitized output</h3><textarea id="sanOut" style="min-height:420px;width:100%">'+esc(text)+'</textarea><div class="field-hint" style="margin-top:10px">Tip: save this as a fixture under <span class="mono">tests/fixtures/</span> after review.</div></div>';}
async function run(){const btn=$('runBtn'); btn.disabled=true; const mode=$('mode').value; const isSan=mode.startsWith('sanitize-'); setStatus(isSan?'Sanitizing locally...':'Running local triage...'); try{const payload=await buildPayload(); const url=isSan?'/api/sanitize':('/api/triage-'+mode); const res=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)}); const data=await res.json(); if(!res.ok) throw new Error(data.error||('Request failed ('+res.status+')')); if(isSan){ currentSanitized=data.sanitized||''; renderSanitized(data.label||payload.filename||payload.path||'input', data.kind||payload.kind||'log', currentSanitized); setStatus('Done. Sanitized output ready (review before sharing).'); } else { $('dlSan').classList.add('hidden'); currentSanitized=''; currentMarkdown=data.markdown||''; renderReport(data.report); setStatus('Done. Severity: '+data.report.severity+' ('+data.report.severity_score+'/100).'); } }catch(e){ setStatus(e.message||String(e), true);} finally{ btn.disabled=false; }}
function download(name, content, type){const blob=new Blob([content],{type}); const a=document.createElement('a'); a.href=URL.createObjectURL(blob); a.download=name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(()=>URL.revokeObjectURL(a.href),500);} 
$('runBtn').addEventListener('click', run);
$('clearBtn').addEventListener('click', ()=>{selectedFile=null; $('fileInput').value=''; $('fileName').textContent='No file selected.'; $('pasteText').value=''; $('localPath').value=''; currentReport=null; currentMarkdown=''; currentSanitized=''; $('dlJson').disabled=true; $('dlMd').disabled=true; $('dlSan').disabled=true; $('dlSan').classList.add('hidden'); $('report').innerHTML='<div class="report-empty"><div class="big">No result yet</div><p>Select an action, provide an input, then run. Triage results include severity, findings, IOCs, timeline, and next steps. Sanitization returns redacted text you can review and download.</p></div>'; setStatus('Cleared.');});
$('dlJson').addEventListener('click', ()=>{ if(currentReport) download((currentReport.analysis_type||'abi')+'-report.json', JSON.stringify(currentReport,null,2), 'application/json'); });
$('dlMd').addEventListener('click', ()=>{ if(currentMarkdown) download((currentReport&&currentReport.analysis_type?currentReport.analysis_type:'abi')+'-report.md', currentMarkdown, 'text/markdown'); });
$('dlSan').addEventListener('click', ()=>{ if(currentSanitized) download(currentSanitizedName, currentSanitized, 'text/plain'); });
updateModeUi();
loadSamples();
</script>
</body>
</html>"""