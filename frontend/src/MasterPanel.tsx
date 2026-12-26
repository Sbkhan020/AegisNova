import {useEffect,useState} from 'react';
import {api} from './api';

export default function MasterPanel({page}:{page:string}){
 const [data,setData]=useState<any>(null),[err,setErr]=useState(''),[msg,setMsg]=useState('');
 const [ip,setIp]=useState(''),[name,setName]=useState(''),[scope,setScope]=useState('192.168.1.0/24');
 const load=async()=>{setErr('');try{
   if(page==='news')setData(await api.news());
   else if(page==='alerts')setData(await api.alerts());
   else if(page==='simulator')setData(await api.simulator());
   else if(page==='inventory')setData({devices:(await api.devices()).devices,assets:(await api.assets()).assets,vulns:(await api.vulns()).findings});
 }catch(e:any){setErr(e.message)}};
 useEffect(()=>{setData(null);setMsg('');if(page!=='ip')load()},[page]);
 const head=(t:string,d:string)=><div className="page-head"><div><p className="eyebrow">AEGISNOVA</p><h1>{t}<span className="green">.</span></h1><p className="muted">{d}</p></div></div>;
 if(page==='ip')return <>{head('IP analyzer','Classification only — reputation needs a configured provider key, never invented.')}
  <div className="panel"><form onSubmit={async e=>{e.preventDefault();try{setData(await api.ip(ip))}catch(x:any){setErr(x.message)}}}>
  <label>IP address<input value={ip} onChange={e=>setIp(e.target.value)} placeholder="8.8.8.8" required/></label>
  <button className="primary">Analyze IP</button></form>{err&&<p className="error">{err}</p>}
  {data&&<div><h3>{data.subject} — {data.risk} ({data.score}/100)</h3><ul>{data.findings?.map((f:string,i:number)=><li key={i}>{f}</li>)}</ul></div>}</div></>;
 return <>{head(page==='news'?'Cybersecurity news':page==='alerts'?'Security alerts':page==='simulator'?'Phishing simulator':'Devices, assets & vulnerabilities',
   page==='news'?'Real RSS headlines (CISA, Hacker News, BleepingComputer, Krebs). Summaries only, original source linked.':
   page==='alerts'?'Alerts from your actual high-risk scans. Acknowledge, resolve, or mark false positive.':
   page==='simulator'?'Safe training examples only. No real phishing, no credential collection.':
   'Inventory only — no endpoint agent and no network probing. Vulnerability entries are potential until verified.')}
  {err&&<p className="error">{err}</p>}{msg&&<p className="success">{msg}</p>}
  {page==='news'&&<div className="panel"><button className="primary" onClick={async()=>{const r=await api.newsRefresh();setMsg(`Fetched: ${r.added} new, ${r.total} total`);load()}}>Fetch latest news</button>
    {!data?.articles?.length&&<p className="muted">{data?.status||'Loading…'}</p>}
    {data?.articles?.map((a:any)=><article key={a.id} style={{padding:'12px 0',borderBottom:'1px solid #223'}}><b>{a.title}</b><p className="muted">{a.publisher} · {a.category} · {a.published_at}</p><p>{a.summary}</p>
    <a href={a.url} target="_blank" rel="noreferrer">Original source</a>{' '}<button className="secondary" onClick={async()=>{await api.bookmark(a.id);load()}}>{a.bookmarked?'Saved ✓':'Bookmark'}</button></article>)}</div>}
  {page==='alerts'&&<div className="panel">{!data?.alerts?.length&&<p className="muted">No alerts — high-risk scans create alerts here.</p>}
    {data?.alerts?.map((a:any)=><div key={a.id} style={{padding:'10px 0'}}><b>{a.severity}</b> {a.title} <span className="muted">[{a.status}]</span>{' '}
    {['acknowledged','resolved','false_positive'].map(s=><button key={s} className="secondary" onClick={async()=>{await api.alertPatch(a.id,s);load()}}>{s.replace('_',' ')}</button>)}</div>)}</div>}
  {page==='simulator'&&<div className="panel"><p className="muted">{data?.label}</p>
    {data?.scenarios?.map((s:any)=><div key={s.id} style={{padding:'12px 0'}}><b>{s.title}</b><p>{s.body}</p><p>{s.question}</p>
    {s.options.map((o:string,i:number)=><button key={i} className="secondary" style={{marginRight:8}} onClick={async()=>{const r=await api.simAnswer(s.id,i);setMsg(`${r.correct?'Correct ✓':'Not quite ✗'} ${r.why}`)}}>{o}</button>)}</div>)}</div>}
  {page==='inventory'&&<div className="panel">
    <h3>Devices</h3>{data?.devices?.map((d:any)=><p key={d.id}>{d.name} — {d.os_info} [{d.status}]</p>)}
    <form onSubmit={async e=>{e.preventDefault();await api.deviceAdd({name,os_info:''});setName('');load()}}><label>Device name<input value={name} onChange={e=>setName(e.target.value)} required/></label><button className="primary">Register device</button></form>
    <h3>Authorized network assets</h3>{data?.assets?.map((a:any)=><p key={a.id}>{a.name} — {a.scope} {a.authorized?'(authorized)':''}</p>)}
    <form onSubmit={async e=>{e.preventDefault();try{await api.assetAdd({name:'Asset',scope,authorized:true});load()}catch(x:any){setErr(x.message)}}}><label>IP/CIDR scope<input value={scope} onChange={e=>setScope(e.target.value)} required/></label><button className="primary">Add authorized asset</button></form>
    <h3>Vulnerability findings (potential until verified)</h3>{data?.vulns?.map((v:any)=><p key={v.id}>{v.asset}: {v.software} {v.version} {v.cve_id} [{v.severity}]</p>)}
  </div>}
 </>;
}
