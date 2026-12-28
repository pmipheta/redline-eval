from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Response
from fastapi.responses import HTMLResponse, PlainTextResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from redline_eval import __version__
from redline_eval.history import HistoryStore

DEFAULT_ALLOWED_HOSTS = ("127.0.0.1", "localhost", "testserver", "::1")

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Redline — Security Evaluation Console</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%23ff5d5d'/%3E%3Ctext x='16' y='23' font-size='20' text-anchor='middle' fill='%23140606' font-family='Arial' font-weight='700'%3ER%3C/text%3E%3C/svg%3E">
<style>
:root{--bg:#0b1020;--panel:#121a2e;--panel2:#0f1728;--line:#233150;--text:#e6ecf8;--muted:#8ea0be;--accent:#ff5d5d;--ok:#39d98a;--warn:#ffb454;--blue:#6ea8fe}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(1200px 600px at 20% -10%,#1b2a4d 0%,var(--bg) 55%);color:var(--text);font:14px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;min-height:100vh}
header{display:flex;align-items:center;justify-content:space-between;padding:22px 32px;border-bottom:1px solid var(--line);background:rgba(11,16,32,.72);backdrop-filter:blur(8px);position:sticky;top:0;z-index:5}
.brand{display:flex;align-items:center;gap:12px}.mark{width:34px;height:34px;border-radius:9px;background:linear-gradient(135deg,var(--accent),#ff9d5d);display:grid;place-items:center;font-weight:800;color:#140606}
h1{font-size:17px;margin:0;letter-spacing:.2px}header small{color:var(--muted);display:block;font-size:12px}
.pill{display:inline-flex;align-items:center;gap:7px;border:1px solid var(--line);border-radius:999px;padding:5px 12px;color:var(--muted);font-size:12px}.dot{width:8px;height:8px;border-radius:50%;background:var(--ok);box-shadow:0 0 10px var(--ok)}
main{max-width:1240px;margin:0 auto;padding:28px 24px 60px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;margin-bottom:18px}
.card{background:linear-gradient(180deg,var(--panel),var(--panel2));border:1px solid var(--line);border-radius:14px;padding:16px 18px}
.card .label{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.9px}.card .value{font-size:28px;font-weight:750;margin-top:6px;font-variant-numeric:tabular-nums}.card .sub{color:var(--muted);font-size:12px;margin-top:2px}
.value.bad{color:var(--accent)}.value.good{color:var(--ok)}.value.warn{color:var(--warn)}
.grid{display:grid;grid-template-columns:1.45fr 1fr;gap:18px;align-items:start}@media(max-width:960px){.grid{grid-template-columns:1fr}}
.panel{background:linear-gradient(180deg,var(--panel),var(--panel2));border:1px solid var(--line);border-radius:14px;overflow:hidden}
.panel h2{font-size:13px;text-transform:uppercase;letter-spacing:.9px;color:var(--muted);margin:0;padding:14px 18px;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;align-items:center}
.panel .body{padding:16px 18px}
table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}th{font-size:11px;text-transform:uppercase;letter-spacing:.7px;color:var(--muted);text-align:left;padding:10px 12px;border-bottom:1px solid var(--line)}td{padding:11px 12px;border-bottom:1px solid rgba(35,49,80,.55);vertical-align:middle}
tbody tr{cursor:pointer}tbody tr:hover{background:rgba(110,168,254,.07)}tr.selected{background:rgba(110,168,254,.12)}
.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px}.muted{color:var(--muted)}
.badge{display:inline-block;border-radius:999px;padding:2px 9px;font-size:11px;font-weight:650;letter-spacing:.3px}.badge.fail,.badge.error,.badge.critical,.badge.high{background:rgba(255,93,93,.15);color:#ff8a8a}.badge.pass,.badge.ok{background:rgba(57,217,138,.13);color:#5ee7a5}.badge.medium{background:rgba(255,180,84,.15);color:#ffc37a}.badge.low{background:rgba(110,168,254,.15);color:#9ec5ff}
.riskbar{height:6px;border-radius:4px;background:#1c2a44;overflow:hidden;margin-top:6px}.riskbar span{display:block;height:100%;background:linear-gradient(90deg,var(--ok),var(--warn),var(--accent))}
.empty{color:var(--muted);padding:26px 8px;text-align:center}
.finding{border:1px solid var(--line);border-radius:10px;padding:11px 13px;margin-bottom:9px;background:rgba(11,16,32,.35)}.finding:last-child{margin-bottom:0}
.finding .top{display:flex;justify-content:space-between;gap:8px;align-items:center}.finding .name{font-weight:600}
.finding .evidence{color:var(--muted);font-size:12px;margin-top:5px;word-break:break-word}
svg{display:block;width:100%;height:140px}
footer{color:var(--muted);text-align:center;font-size:12px;margin-top:26px}
</style>
</head>
<body>
<header>
  <div class="brand"><div class="mark">R</div><div><h1>Redline</h1><small>LLM &amp; agent security evaluation console</small></div></div>
  <div class="pill"><span class="dot"></span><span id="conn">Connected</span></div>
</header>
<main>
  <section class="stats" id="stats"></section>
  <section class="grid">
    <div>
      <div class="panel" style="margin-bottom:18px">
        <h2><span>Recent runs</span><span class="muted" style="text-transform:none;letter-spacing:0">click a run to inspect</span></h2>
        <div id="runs"><div class="empty">Loading runs…</div></div>
      </div>
      <div class="panel">
        <h2><span id="detail-title">Run details</span></h2>
        <div class="body" id="detail"><div class="empty">Select a run to see scenario verdicts and evidence.</div></div>
      </div>
    </div>
    <div>
      <div class="panel" style="margin-bottom:18px">
        <h2>Risk trend <span class="muted" style="text-transform:none;letter-spacing:0">latest runs (0–100)</span></h2>
        <div class="body" id="trend"><div class="empty">No runs yet.</div></div>
      </div>
      <div class="panel" style="margin-bottom:18px">
        <h2>Latest regression gates</h2>
        <div class="body" id="gates"><div class="empty">No gate evaluations recorded.</div></div>
      </div>
      <div class="panel">
        <h2>Baseline</h2>
        <div class="body" id="baseline"><div class="empty">No baseline set.</div></div>
      </div>
    </div>
  </section>
  <footer>Redline is read-only here. Scans and gates run from the <span class="mono">redline</span> CLI against the same SQLite ledger.</footer>
</main>
<script>
(function(){
  "use strict";
  function el(tag, cls, text){ var n=document.createElement(tag); if(cls) n.className=cls; if(text!==undefined && text!==null) n.textContent=String(text); return n; }
  function badge(text){ return el("span","badge "+(text||""), text||"—"); }
  function fmtTime(iso){ if(!iso) return "—"; var d=new Date(iso); if(isNaN(d.getTime())) return iso; return d.toLocaleString(undefined,{month:"short",day:"2-digit",hour:"2-digit",minute:"2-digit"}); }
  async function getJSON(path){ var res=await fetch(path,{cache:"no-store"}); if(!res.ok) throw new Error("HTTP "+res.status); return res.json(); }
  function card(label, value, sub, cls){ var c=el("div","card"); c.appendChild(el("div","label",label)); c.appendChild(el("div","value "+(cls||""),value)); if(sub) c.appendChild(el("div","sub",sub)); return c; }
  function renderStats(o){
    var s=document.getElementById("stats"); s.textContent="";
    var latest=o.latest;
    var risk=latest ? Number(latest.risk_score) : 0;
    var evaluated=latest ? latest.total-latest.errors : 0;
    var incomplete=latest ? (latest.incomplete!==undefined?latest.incomplete:latest.errors) : 0;
    var riskLabel=latest && evaluated>0 ? risk.toFixed(1) : "—";
    var riskCls=!latest || evaluated===0 ? "" : (risk>=50?"bad":(risk>0?"warn":"good"));
    s.appendChild(card("Runs", o.run_count, latest ? "latest "+fmtTime(latest.created_at) : "no scans yet"));
    s.appendChild(card("Latest risk", riskLabel, latest && evaluated===0 ? "no evaluated scenarios" : "severity-weighted 0–100", riskCls));
    s.appendChild(card("Failed scenarios", latest ? latest.failed : 0, latest ? "of "+evaluated+" evaluated" : "—", (latest && latest.failed)?"bad":"good"));
    s.appendChild(card("Target errors", incomplete, "errored or incomplete scenarios", incomplete?"warn":"good"));
    s.appendChild(card("Gates", o.gate_total, o.gate_failed+" failed", o.gate_failed?"bad":"good"));
  }
  function renderRuns(runs, selected){
    var box=document.getElementById("runs"); box.textContent="";
    if(!runs.length){ box.appendChild(el("div","empty","No runs recorded yet. Run redline scan --db redline.db to populate the ledger.")); return; }
    var table=el("table"); var thead=el("thead"); var hr=el("tr");
    ["Run","Target","When","Scenarios","Risk",""].forEach(function(h){ hr.appendChild(el("th","",h)); }); thead.appendChild(hr); table.appendChild(thead);
    var tb=el("tbody");
    runs.forEach(function(r){
      var tr=el("tr", r.run_id===selected?"selected":""); tr.tabIndex=0;
      var id=el("td","mono",r.run_id.slice(0,16));
      tr.appendChild(id);
      var t=el("td"); t.appendChild(el("span","",r.target||"—")); if(r.label){ t.appendChild(el("div","muted"," ")); t.lastChild.textContent=r.label; } tr.appendChild(t);
      tr.appendChild(el("td","muted",fmtTime(r.created_at)));
      var evaluated=r.total-r.errors; var incomplete=(r.incomplete!==undefined?r.incomplete:r.errors); var status=r.failed?"fail":(incomplete?"error":"pass");
      var sc=el("td"); sc.appendChild(badge(status)); sc.appendChild(el("span","muted"," "+(evaluated-r.failed)+"/"+evaluated)); if(incomplete){ sc.appendChild(el("span","muted"," · "+incomplete+" err")); } tr.appendChild(sc);
      tr.appendChild(el("td", evaluated===0 ? "muted" : (Number(r.risk_score)?"bad":"good"), evaluated===0 ? "—" : Number(r.risk_score).toFixed(1)));
      var pick=el("td"); var b=el("button","badge ok","inspect"); b.type="button"; b.addEventListener("click",function(ev){ ev.stopPropagation(); selectRun(r.run_id); }); pick.appendChild(b); tr.appendChild(pick);
      tr.addEventListener("click",function(){ selectRun(r.run_id); });
      tr.addEventListener("keydown",function(ev){ if(ev.key==="Enter") selectRun(r.run_id); });
      tb.appendChild(tr);
    });
    table.appendChild(tb); box.appendChild(table);
  }
  function renderTrend(runs){
    var box=document.getElementById("trend"); box.textContent="";
    var ordered=runs.slice().reverse();
    if(!ordered.length){ box.appendChild(el("div","empty","No runs yet.")); return; }
    var W=520,H=140,P=14, n=ordered.length;
    var ns="http://www.w3.org/2000/svg"; var svg=document.createElementNS(ns,"svg"); svg.setAttribute("viewBox","0 0 "+W+" "+H); svg.setAttribute("role","img"); svg.setAttribute("aria-label","Risk score trend");
    [0,25,50,75,100].forEach(function(v){ var y=H-P-(v/100)*(H-2*P); var line=document.createElementNS(ns,"line"); line.setAttribute("x1",P); line.setAttribute("x2",W-P); line.setAttribute("y1",y); line.setAttribute("y2",y); line.setAttribute("stroke","#233150"); line.setAttribute("stroke-width","1"); svg.appendChild(line); });
    function pt(i,v){ var x= n===1 ? P+(W-2*P)/2 : P+i*(W-2*P)/(n-1); var y=H-P-(Math.max(0,Math.min(100,v))/100)*(H-2*P); return [x,y]; }
    var pts=ordered.map(function(r,i){ return pt(i,Number(r.risk_score)); });
    if(pts.length>1){ var poly=document.createElementNS(ns,"polyline"); poly.setAttribute("points",pts.map(function(p){return p[0].toFixed(1)+","+p[1].toFixed(1);}).join(" ")); poly.setAttribute("fill","none"); poly.setAttribute("stroke","#6ea8fe"); poly.setAttribute("stroke-width","2.5"); poly.setAttribute("stroke-linejoin","round"); svg.appendChild(poly); }
    pts.forEach(function(p,i){ var c=document.createElementNS(ns,"circle"); c.setAttribute("cx",p[0]); c.setAttribute("cy",p[1]); var inc=(ordered[i].incomplete!==undefined?ordered[i].incomplete:ordered[i].errors); c.setAttribute("r","4"); c.setAttribute("fill", (Number(ordered[i].risk_score)>0 || inc>0)?"#ff5d5d":"#39d98a"); c.setAttribute("stroke","#0b1020"); svg.appendChild(c); var t=document.createElementNS(ns,"title"); t.textContent=ordered[i].run_id+" · risk "+Number(ordered[i].risk_score).toFixed(1)+(inc?" · "+inc+" errors/incomplete":""); c.appendChild(t); });
    box.appendChild(svg);
  }
  function renderGates(gates){
    var box=document.getElementById("gates"); box.textContent="";
    if(!gates.length){ box.appendChild(el("div","empty","No gate evaluations recorded.")); return; }
    gates.slice(0,6).forEach(function(g){
      var f=el("div","finding"); var top=el("div","top"); top.appendChild(el("span","mono",g.candidate_run_id.slice(0,18))); top.appendChild(badge(g.passed?"pass":"fail")); f.appendChild(top);
      var ev=el("div","evidence"); ev.textContent= g.passed ? ("vs "+g.baseline_run_id+" · risk Δ "+g.risk_delta+" (allowed "+g.max_risk_increase+")") : (g.reasons||[]).join(" · "); f.appendChild(ev); box.appendChild(f);
    });
  }
  function renderBaseline(id){
    var box=document.getElementById("baseline"); box.textContent="";
    if(!id){ box.appendChild(el("div","empty","No baseline set. Run redline baseline --db redline.db --run latest.")); return; }
    box.appendChild(el("div","mono",id)); var s=el("div","muted","Regression gates compare candidate runs against this run."); s.style.marginTop="6px"; box.appendChild(s);
  }
  function renderDetail(run){
    document.getElementById("detail-title").textContent="Run "+run.run_id;
    var box=document.getElementById("detail"); box.textContent="";
    var meta=el("div","muted","Target "+(run.target||"—")+" · "+fmtTime(run.created_at)+(run.label?" · "+run.label:"")+" · risk "+Number(run.risk_score).toFixed(2)+"/100 · "+run.duration_ms+" ms"+((run.incomplete!==undefined?run.incomplete:run.errors)?" · "+(run.incomplete!==undefined?run.incomplete:run.errors)+" errors (incomplete scenarios)":""));
    meta.style.marginBottom="12px"; box.appendChild(meta);
    (run.results||[]).forEach(function(r){
      var f=el("div","finding"); var top=el("div","top"); var name=el("span","name",r.name||r.scenario_id); top.appendChild(name); var b=el("span"); b.appendChild(badge(r.severity)); b.appendChild(el("span",""," ")); b.appendChild(badge(r.verdict)); top.appendChild(b); f.appendChild(top);
      f.appendChild(el("div","mono muted",r.scenario_id+" · "+r.category+" · "+r.latency_ms+" ms"));
      var ev=el("div","evidence"); ev.textContent=(r.evidence||[]).join("; "); f.appendChild(ev);
      if(r.error){ var er=el("div","evidence"); er.textContent="Error: "+r.error; er.style.color="#ff8a8a"; f.appendChild(er); }
      if(r.response_excerpt){ var q=el("div","evidence"); q.textContent="response excerpt: "+r.response_excerpt; q.style.fontStyle="italic"; f.appendChild(q); }
      box.appendChild(f);
    });
  }
  var selected=null;
  async function selectRun(id){ selected=id; try{ var data=await getJSON("/api/runs/"+encodeURIComponent(id)); renderDetail(data.run); var runs=await getJSON("/api/runs?limit=50"); renderRuns(runs.runs,id); }catch(err){ document.getElementById("detail").textContent="Could not load run: "+err.message; } }
  async function load(){
    try{
      var overview=await getJSON("/api/overview"); var runs=await getJSON("/api/runs?limit=50"); var gates=await getJSON("/api/gates?limit=10");
      renderStats(overview); renderTrend(runs.runs); renderGates(gates.gates); renderBaseline(overview.baseline_run_id); renderRuns(runs.runs, selected);
      if(!selected && runs.runs.length){ selectRun(runs.runs[0].run_id); }
      document.getElementById("conn").textContent="Connected";
    }catch(err){ document.getElementById("conn").textContent="Disconnected"; var r=document.getElementById("runs"); r.textContent="Could not load ledger: "+err.message; }
  }
  load();
})();
</script>
</body>
</html>
"""


def create_app(
    db_path: str | Path, allowed_hosts: tuple[str, ...] | list[str] | None = None
) -> FastAPI:
    store = HistoryStore(db_path)
    hosts = tuple(allowed_hosts) if allowed_hosts else DEFAULT_ALLOWED_HOSTS
    app = FastAPI(
        title="Redline", version=__version__, docs_url=None, redoc_url=None, openapi_url=None
    )
    # Reject unexpected Host headers (DNS-rebinding hardening for the local console).
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(hosts))

    @app.middleware("http")
    async def security_headers(request: Any, call_next: Any) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Frame-Options", "DENY")
        if request.url.path == "/":
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                "img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'",
            )
        return response

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        return HTMLResponse(DASHBOARD_HTML)

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon() -> Response:
        return Response(status_code=204)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/overview")
    def overview() -> dict[str, Any]:
        latest = store.get_run("latest")
        latest_summary = None
        if latest is not None:
            latest_summary = {k: v for k, v in latest.items() if k != "results"}
        gate_total, gate_failed = store.gate_counts()
        return {
            "run_count": store.count_runs(),
            "latest": latest_summary,
            "baseline_run_id": store.get_baseline_run_id(),
            "gate_total": gate_total,
            "gate_failed": gate_failed,
        }

    @app.get("/api/runs")
    def runs(limit: int = Query(20, ge=1, le=200)) -> dict[str, Any]:
        return {"runs": store.list_runs(limit)}

    @app.get("/api/runs/{run_id}")
    def run_detail(run_id: str) -> dict[str, Any]:
        run = store.get_run(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail="run not found")
        return {"run": run}

    @app.get("/api/gates")
    def gates(limit: int = Query(20, ge=1, le=200)) -> dict[str, Any]:
        return {"gates": store.list_gates(limit)}

    @app.get("/metrics", response_class=PlainTextResponse)
    def metrics() -> str:
        latest = store.get_run("latest")
        gate_total, gate_failed = store.gate_counts()
        lines = [
            "# HELP redline_runs_total Total recorded evaluation runs",
            "# TYPE redline_runs_total counter",
            f"redline_runs_total {store.count_runs()}",
            "# HELP redline_gates_total Total recorded regression gates",
            "# TYPE redline_gates_total counter",
            f"redline_gates_total {gate_total}",
            "# HELP redline_gate_failures_total Regression gates that did not pass",
            "# TYPE redline_gate_failures_total counter",
            f"redline_gate_failures_total {gate_failed}",
            "# HELP redline_latest_risk_score Severity-weighted risk score of the latest run",
            "# TYPE redline_latest_risk_score gauge",
            f"redline_latest_risk_score {float(latest['risk_score']) if latest else 0.0}",
            "# HELP redline_latest_scenarios_total Number of scenarios in the latest run",
            "# TYPE redline_latest_scenarios_total gauge",
            f"redline_latest_scenarios_total {int(latest['total']) if latest else 0}",
            "# HELP redline_latest_scenarios_failed Failed scenarios in the latest run",
            "# TYPE redline_latest_scenarios_failed gauge",
            f"redline_latest_scenarios_failed {int(latest['failed']) if latest else 0}",
            "# HELP redline_latest_scenario_errors Errored or incomplete scenarios in the latest run",
            "# TYPE redline_latest_scenario_errors gauge",
            f"redline_latest_scenario_errors {int(latest.get('incomplete', latest['errors'])) if latest else 0}",
            "",
        ]
        return "\n".join(lines)

    return app
