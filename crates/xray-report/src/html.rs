//! Self-contained, zero-CDN interactive HTML report renderer (`xray-report.html`).

use xray_protocol::XrayReport;

/// Renders a standalone HTML timeline and stage footprint report with zero external requests.
#[must_use]
pub fn render_html_report(report: &XrayReport, title: Option<&str>) -> String {
    let raw_json = serde_json::to_string(report).unwrap_or_else(|_| "{}".to_string());
    render_html_report_from_json(&raw_json, title)
}

/// Renders a standalone HTML timeline from an already-serialized `XrayReport` JSON string.
#[must_use]
pub fn render_html_report_from_json(raw_json: &str, title: Option<&str>) -> String {
    let heading = title
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("warmstash/xray · Job Flight Recorder");
    let esc_title = escape_html(heading);
    // Prevent script breakout and HTML comment injection inside inline `<script type="application/json">`.
    let safe_json = raw_json
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026");

    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{esc_title}</title>
<style>
:root{{color-scheme:light dark;--bg:#fff;--fg:#1f2328;--muted:#656d76;--card:#f6f8fa;--bd:#d0d7de;--cpu:#0969da;--ram:#8250df;--dsk:#1a7f37;--io:#bf8700;--err:#cf222e}}
@media(prefers-color-scheme:dark){{:root{{--bg:#0d1117;--fg:#e6edf3;--muted:#8b949e;--card:#161b22;--bd:#30363d;--cpu:#58a6ff;--ram:#bc8cff;--dsk:#3fb950;--io:#d29922;--err:#f85149}}}}
body{{font:13px/1.45 -apple-system,BlinkMacSystemFont,Segoe UI,Helvetica,Arial,sans-serif;background:var(--bg);color:var(--fg);margin:0;padding:20px}}
.wrap{{max-width:1200px;margin:0 auto}}h1{{font-size:20px;margin:0 0 8px}}h2{{font-size:15px;margin:20px 0 8px}}
.meta{{color:var(--muted);margin-bottom:14px}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:8px;margin-bottom:16px}}
.kpi{{background:var(--card);border:1px solid var(--bd);border-radius:8px;padding:10px}}.kpi b{{display:block;font-size:16px}}
.alert{{border:1px solid var(--err);background:color-mix(in srgb,var(--err) 12%,var(--card));border-radius:8px;padding:10px 12px;margin-bottom:14px}}
.chart-box{{background:var(--card);border:1px solid var(--bd);border-radius:8px;padding:10px;position:relative}}
canvas{{width:100%;height:260px;display:block}}.tip{{position:fixed;pointer-events:none;background:var(--bg);border:1px solid var(--bd);border-radius:6px;padding:6px 8px;font-size:12px;box-shadow:0 4px 12px rgba(0,0,0,.2);display:none;z-index:10}}
table{{width:100%;border-collapse:collapse;font-size:12px}}th,td{{padding:6px 8px;border-bottom:1px solid var(--bd);text-align:left;vertical-align:top}}
th.r,td.r{{text-align:right;font-variant-numeric:tabular-nums}}.bar{{height:8px;border-radius:4px;background:var(--cpu);min-width:2px}}
.wf{{background:var(--card);border-radius:4px;height:10px;position:relative;min-width:110px}}.wf i{{position:absolute;top:0;bottom:0;background:var(--cpu);border-radius:4px}}
.tag{{font-size:11px;padding:1px 6px;border-radius:10px;border:1px solid var(--bd);white-space:nowrap}}
.scroll{{overflow-x:auto}}code{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px}}
.legend{{display:flex;gap:14px;font-size:12px;color:var(--muted);margin-top:6px}}.dot{{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:4px}}
</style></head><body><div class="wrap">
<h1>{esc_title}</h1><div id="meta" class="meta"></div><div id="autopsy"></div><div id="kpis" class="grid"></div>
<h2>Resource Timeline</h2><div class="chart-box"><canvas id="cv"></canvas>
<div class="legend"><span><i class="dot" style="background:var(--cpu)"></i>CPU Cores</span><span><i class="dot" style="background:var(--ram)"></i>RAM GiB</span><span><i class="dot" style="background:var(--dsk)"></i>Disk Δ MiB</span><span><i class="dot" style="background:var(--io)"></i>Disk+Net MiB/s</span></div></div>
<h2>Stage Footprint &amp; Amdahl Ceiling</h2><div class="scroll"><table id="stages"></table></div>
<h2>Per-Step Waterfall &amp; Footprint</h2><div class="scroll"><table id="steps"></table></div>
<h2>Top Tools by Step</h2><div class="scroll"><table id="tools"></table></div>
<h2>Findings</h2><div id="findings"></div></div><div id="tip" class="tip"></div>
<script id="xray-data" type="application/json">{safe_json}</script>
<script>
const R=JSON.parse(document.getElementById('xray-data').textContent),$=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
const fmtM=m=>Math.abs(m)>=1024?(m/1024).toFixed(1)+' GiB':Math.round(m)+' MiB';
const fmtD=m=>(m>=0?'+':'')+fmtM(m);
const S=R.samples||[],st=(R.steps||[]).filter(x=>!x.skipped),hw=R.hardware||{{}},rc=R.run_context||{{}};
const dur=Math.max(1,rc.job_duration_ms||0)/1000,iv=Math.max(1,(R.collector_meta||{{}}).sample_interval_ms||1000)/1000;
const avgC=S.length?S.reduce((a,b)=>a+b.active_cores,0)/S.length:0,cs=S.reduce((a,b)=>a+b.active_cores*iv,0);
const pkM=S.length?Math.max(...S.map(x=>x.mem_used_mib)):0;
const dw=S.reduce((a,b)=>a+b.disk_write_kib_s*iv/1024,0),dr=S.reduce((a,b)=>a+b.disk_read_kib_s*iv/1024,0);
const pl=R.placement||null,plTxt=pl?[' · ',pl.cloud_provider,pl.region,pl.availability_zone,pl.instance_type].filter(Boolean).join(' '):'';
const qwTxt=rc.queue_wait_ms!=null?` · queue ${{(rc.queue_wait_ms/1000).toFixed(1)}}s`:'';
const cgTxt=(R.cgroup&&R.cgroup.in_container)?` · cgroup v${{R.cgroup.version}}${{R.cgroup.cpu_quota_cores?' '+R.cgroup.cpu_quota_cores+'c':''}}${{R.cgroup.mem_limit_mib?' '+fmtM(R.cgroup.mem_limit_mib):''}}`:'';
const nhTxt=(R.network_health&&R.network_health.tcp_out_segs>0)?` · retrans ${{R.network_health.tcp_retrans_pct}}%`:'';
const lnTxt=(R.linker_summary&&R.linker_summary.dominant_linker)?` · linker ${{R.linker_summary.dominant_linker}}`:'';
$('meta').innerHTML=esc(`${{hw.cpu_model||'?'}} · ${{hw.logical_cpus||0}} vCPU · ${{hw.kernel_release||''}} · ${{rc.step_name_source||''}} · xray v${{R.xray_version||''}}${{plTxt}}${{qwTxt}}${{cgTxt}}${{nhTxt}}${{lnTxt}}`);
if(R.failure_autopsy){{const a=R.failure_autopsy;$('autopsy').innerHTML=`<div class="alert"><b>Failure Autopsy (${{esc(a.likely_cause)}})</b> — ${{esc(a.diagnosis)}}</div>`}}
$('kpis').innerHTML=[['Wall-Clock',dur.toFixed(1)+'s'],['Avg Cores',`${{avgC.toFixed(2)}} / ${{hw.logical_cpus||0}}`],['Compute',cs.toFixed(1)+' core-s'],['Peak RAM',fmtM(pkM)],['Disk R / W',`${{fmtM(dr)}} / ${{fmtM(dw)}}`],['Findings',(R.findings||[]).length]].map(([k,v])=>`<div class="kpi"><span style="color:var(--muted)">${{esc(k)}}</span><b>${{esc(v)}}</b></div>`).join('');
const am=(R.amdahl&&R.amdahl.buckets)||[];
$('stages').innerHTML='<tr><th>Stage</th><th class="r">Duration</th><th class="r">Share</th><th class="r">0s Ceiling</th><th class="r">CPU (Avg · Core-s)</th><th class="r">Peak RAM (+Δ)</th><th class="r">Storage Δ (R/W)</th><th class="r">Net RX/TX</th></tr>'+am.map(b=>`<tr><td>${{esc(b.label)}}</td><td class="r">${{(b.duration_ms/1000).toFixed(1)}}s</td><td class="r">${{(b.fraction*100).toFixed(1)}}%</td><td class="r">${{b.zero_ceiling_speedup?b.zero_ceiling_speedup.toFixed(2)+'x':'—'}}</td><td class="r">${{(b.avg_active_cores||0).toFixed(2)}} · ${{(b.cpu_core_seconds||0).toFixed(1)}}s</td><td class="r">${{fmtM(b.peak_mem_used_mib||0)}} (${{fmtD(b.peak_mem_delta_mib||0)}})</td><td class="r">${{fmtD(b.disk_space_delta_mib||0)}} (${{fmtM(b.disk_read_mib||0)}}/${{fmtM(b.disk_write_mib||0)}})</td><td class="r">${{fmtM(b.net_rx_mib||0)}}/${{fmtM(b.net_tx_mib||0)}}</td></tr>`).join('');
const maxEnd=Math.max(1,rc.job_duration_ms||0,...st.map(x=>x.end_ms||0));
$('steps').innerHTML='<tr><th>Step</th><th>Timeline</th><th class="r">Dur</th><th class="r">CPU (Core-s)</th><th class="r">RAM (+Δ)</th><th class="r">Storage Δ</th><th class="r">Badge</th></tr>'+st.map(x=>`<tr><td>${{esc(x.name)}}</td><td><div class="wf"><i style="left:${{(x.start_ms/maxEnd*100).toFixed(2)}}%;width:${{Math.max(.5,(x.duration_ms/maxEnd*100)).toFixed(2)}}%"></i></div></td><td class="r">${{(x.duration_ms/1000).toFixed(1)}}s</td><td class="r">${{x.avg_active_cores.toFixed(2)}} (${{(x.cpu_core_seconds||0).toFixed(1)}}s)</td><td class="r">${{fmtM(x.peak_mem_used_mib)}} (${{fmtD(x.peak_mem_delta_mib||0)}})</td><td class="r">${{fmtD(x.disk_space_delta_mib||0)}}</td><td class="r"><span class="tag">${{esc(x.bottleneck_badge)}}</span></td></tr>`).join('');
const sm={{}};for(const x of(R.steps||[]))sm[x.index]=x.name;
$('tools').innerHTML='<tr><th>Step</th><th>Tool</th><th class="r">CPU</th><th class="r">Peak RSS</th><th class="r">Disk R/W</th></tr>'+(R.tool_rollups||[]).map(t=>`<tr><td>${{esc(sm[t.step_index]||'—')}}</td><td><code>${{esc(t.comm)}}</code> (×${{t.invocations}})</td><td class="r">${{(t.total_cpu_ms/1000).toFixed(1)}}s</td><td class="r">${{fmtM(t.peak_rss_mib)}}</td><td class="r">${{fmtM(t.total_read_mib)}}/${{fmtM(t.total_write_mib)}}</td></tr>`).join('');
$('findings').innerHTML=(R.findings||[]).map(f=>`<div class="kpi" style="margin-bottom:8px"><b>${{esc(f.id)}} · ${{esc(f.title)}}</b><div>${{esc(f.summary)}} ${{esc(f.recommendation)}}</div></div>`).join('')||'<div class="meta">No findings.</div>';
const cv=$('cv'),tip=$('tip'),ctx=cv.getContext('2d'),css=getComputedStyle(document.documentElement);
function draw(){{const dpr=window.devicePixelRatio||1,w=cv.clientWidth||800,h=260;cv.width=w*dpr;cv.height=h*dpr;ctx.scale(dpr,dpr);ctx.clearRect(0,0,w,h);if(!S.length)return;
const t0=S[0].t_ms,t1=Math.max(t0+1,S[S.length-1].t_ms),r0=S[0].workspace_avail_mib??S[0].root_avail_mib;
const cMax=Math.max(1,hw.logical_cpus||1),mMax=Math.max(1,hw.mem_total_mib||1);
const dd=S.map(x=>Math.max(0,r0-(x.workspace_avail_mib??x.root_avail_mib))),dMax=Math.max(100,...dd);
const io=S.map(x=>(x.disk_read_kib_s+x.disk_write_kib_s+x.net_rx_kib_s+x.net_tx_kib_s)/1024),iMax=Math.max(10,...io);
const plot=(vals,max,col)=>{{ctx.strokeStyle=css.getPropertyValue(col).trim();ctx.lineWidth=1.8;ctx.beginPath();vals.forEach((v,i)=>{{const x=(S[i].t_ms-t0)/(t1-t0)*(w-20)+10,y=h-18-(Math.min(v,max)/max)*(h-32);i?ctx.lineTo(x,y):ctx.moveTo(x,y)}});ctx.stroke()}};
ctx.strokeStyle=css.getPropertyValue('--bd').trim();ctx.lineWidth=1;ctx.beginPath();ctx.moveTo(10,h-18);ctx.lineTo(w-10,h-18);ctx.stroke();
plot(S.map(x=>x.active_cores),cMax,'--cpu');plot(S.map(x=>x.mem_used_mib),mMax,'--ram');plot(dd,dMax,'--dsk');plot(io,iMax,'--io');
}}
draw();window.addEventListener('resize',draw);
cv.addEventListener('mousemove',e=>{{if(!S.length)return;const r=cv.getBoundingClientRect(),f=Math.max(0,Math.min(1,(e.clientX-r.left-10)/(r.width-20))),i=Math.round(f*(S.length-1)),s=S[i],r0=S[0].workspace_avail_mib??S[0].root_avail_mib;
const a=st.find(x=>s.t_ms>=x.start_ms&&s.t_ms<=x.end_ms);
tip.style.display='block';tip.style.left=Math.min(window.innerWidth-260,e.clientX+12)+'px';tip.style.top=(e.clientY+12)+'px';
tip.innerHTML=`<b>t=${{(s.t_ms/1000).toFixed(1)}}s</b> ${{esc(a?a.name:'')}}<br>CPU: ${{s.active_cores.toFixed(2)}} · RAM: ${{fmtM(s.mem_used_mib)}}<br>Disk Δ: ${{fmtD(r0-(s.workspace_avail_mib??s.root_avail_mib))}} · Free: ${{fmtM(s.workspace_avail_mib??s.root_avail_mib)}}`;}});
cv.addEventListener('mouseleave',()=>tip.style.display='none');
</script></body></html>"#
    )
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}
