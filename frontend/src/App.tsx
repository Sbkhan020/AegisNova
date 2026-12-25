import {useEffect,useState} from 'react';
import type {FormEvent} from 'react';
import {Shield,Activity,Globe,Mail,FileSearch,Network,History,LogOut,LockKeyhole,ChevronRight,AlertTriangle,CheckCircle2,Download,Users,Terminal,RefreshCw,BookOpen,Bot,Radar,Settings,Bell,KeyRound,FileText} from 'lucide-react';
import {api,setToken,ApiError,isMfaRequired} from './api';

type User={id:number;name:string;email:string;role:string;mfa_enabled?:boolean;is_active?:boolean};
type NotificationItem={id?:number|string;title?:string;message?:string;body?:string;severity?:string;level?:string;read?:boolean;is_read?:boolean;created_at?:string;[k:string]:unknown};
type TrendPoint={label:string;count:number;high:number}; type Report={id:number;type:string;subject:string;risk:string;score:number;findings:string[];summary:string;metadata:Record<string,unknown>;created_at:string};
type Dash={total_scans:number;high_risk:number;medium_risk?:number;low_risk:number;recent:Report[];by_type?:Record<string,number>|{type?:string;name?:string;count?:number;total?:number}[];recent_by_type?:Record<string,number>|{type?:string;name?:string;count?:number;total?:number}[];trends?:unknown;trends_14d?:unknown;last_30_days?:{date:string;scans?:number;count?:number;high_risk?:number}[];avg_score?:number;notifications?:NotificationItem[]};
const MAX_FILE_BYTES=5*1024*1024;
const emptyDash:Dash={total_scans:0,high_risk:0,low_risk:0,recent:[]};
export default function App(){
 const [user,setUser]=useState<User|null>(null),[tokenState,setTokenState]=useState(''),[authMode,setAuthMode]=useState<'login'|'register'>('login'),[page,setPage]=useState('overview'),[dash,setDash]=useState<Dash>(emptyDash),[scans,setScans]=useState<Report[]>([]),[report,setReport]=useState<Report|null>(null),[busy,setBusy]=useState(false),[error,setError]=useState(''),[notice,setNotice]=useState('');
 const [name,setName]=useState(''),[email,setEmail]=useState(''),[password,setPassword]=useState(''),[url,setUrl]=useState(''),[emailText,setEmailText]=useState(''),[scope,setScope]=useState('192.168.1.0/24'),[file,setFile]=useState<File|null>(null),[admin,setAdmin]=useState<any>(null),[fileError,setFileError]=useState('');
 const [authView,setAuthView]=useState<'auth'|'forgot'|'reset'>('auth'),[mfaRequired,setMfaRequired]=useState(false),[mfaCode,setMfaCode]=useState(''),[resetToken,setResetToken]=useState(''),[newPassword,setNewPassword]=useState(''),[devResetToken,setDevResetToken]=useState(''),[authNotice,setAuthNotice]=useState(''),[dashLoading,setDashLoading]=useState(false),[downloading,setDownloading]=useState('');
 const auth=async(e:FormEvent)=>{e.preventDefault();setBusy(true);setError('');setAuthNotice('');try{const d=authMode==='login'?await api.login(mfaRequired?{email,password,mfa_code:mfaCode.trim()}:{email,password}):await api.register({name,email,password});setToken(d.access_token);setTokenState(d.access_token);setUser(d.user);setMfaRequired(false);setMfaCode('');setPassword('');setNotice('Welcome to AegisNova');}catch(x){if(authMode==='login'&&isMfaRequired(x)){setMfaRequired(true);setError(mfaCode?'That MFA code was not accepted. Enter the current 6-digit code (or a recovery code) and try again.':'This account has MFA enabled. Enter the 6-digit code from your authenticator app to finish signing in.');}else setError((x as Error).message)}finally{setBusy(false)}};
 const requestReset=async(e:FormEvent)=>{e.preventDefault();setBusy(true);setError('');setAuthNotice('');try{const d=await api.passwordResetRequest(email);const dev=typeof d?.dev_reset_token==='string'?d.dev_reset_token:'';setDevResetToken(dev);if(dev)setResetToken(dev);setAuthNotice(d?.message||'If an account exists for that email, password reset instructions have been sent.');setAuthView('reset');}catch(x){setError(x instanceof ApiError&&x.unavailable?'Password reset is not available on this server yet.':(x as Error).message)}finally{setBusy(false)}};
 const confirmReset=async(e:FormEvent)=>{e.preventDefault();setBusy(true);setError('');setAuthNotice('');try{await api.passwordResetConfirm(resetToken.trim(),newPassword);setResetToken('');setNewPassword('');setDevResetToken('');setPassword('');setAuthView('auth');setAuthMode('login');setAuthNotice('Password updated. Sign in with your new password.');}catch(x){setError(x instanceof ApiError&&x.unavailable?'Password reset is not available on this server yet.':(x as Error).message)}finally{setBusy(false)}};
 const logout=async()=>{try{await api.logout()}catch{/* local sign-out still proceeds */}setToken(null);setTokenState('');setUser(null);setPage('overview');setReport(null);setDash(emptyDash);setScans([]);setAdmin(null);setUrl('');setEmailText('');setScope('192.168.1.0/24');setFile(null);setFileError('');setPassword('');setName('');setEmail('');setError('');setNotice('');setBusy(false);setMfaRequired(false);setMfaCode('');setAuthView('auth');setAuthNotice('')};
 const refresh=async()=>{if(!tokenState)return;setDashLoading(true);try{const [d,s]=await Promise.all([api.dashboard(),api.scans()]);setDash({...emptyDash,...d,recent:Array.isArray(d?.recent)?d.recent:[]});setScans(Array.isArray(s)?s:[])}catch(e){setError((e as Error).message)}finally{setDashLoading(false)}};
 useEffect(()=>{if(tokenState){refresh();api.me().then(setUser).catch(logout)}},[tokenState]);
 const run=async(fn:()=>Promise<any>)=>{setBusy(true);setError('');setNotice('');try{const r=await fn();setReport(r);setNotice('Analysis completed and report saved to your history.');await refresh()}catch(e){setError((e as Error).message)}finally{setBusy(false)}};
 const openReport=async(id:number)=>{try{setReport(await api.detail(id));setPage('report')}catch(e){setError((e as Error).message)}};
 const downloadReport=async(id:number,format:'json'|'pdf')=>{setDownloading(`${id}-${format}`);setError('');try{await api.downloadReport(id,format);setNotice(`Report #${id} ${format.toUpperCase()} download started.`)}catch(e){setError(e instanceof ApiError&&e.unavailable?`Server ${format.toUpperCase()} export is not available on this deployment yet.${format==='json'?' You can still use the local JSON export.':''}`:(e as Error).message)}finally{setDownloading('')}};
 const exportReport=()=>{if(!report)return;const blob=new Blob([JSON.stringify(report,null,2)],{type:'application/json'});const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=`aegisnova-report-${report.id||'latest'}.json`;a.click();URL.revokeObjectURL(a.href)};
 const pickFile=(f:File|null)=>{if(!f){setFile(null);setFileError('');return} if(f.size>MAX_FILE_BYTES){setFile(null);setFileError(`"${f.name}" is ${(f.size/1024/1024).toFixed(2)} MB — the limit is 5 MB. Choose a smaller file.`);return} if(f.size===0){setFile(null);setFileError('That file is empty (0 bytes). Choose a file with content.');return} setFile(f);setFileError('')};
 const nav=[['overview','Overview',Activity],['url','URL Analyzer',Globe],['email','Email Analyzer',Mail],['file','File Hash Lab',FileSearch],['network','Network Scope',Network],['history','Scan History',History],['threat','Threat Intelligence',Radar],['learn','Learning Center',BookOpen],['assistant','Nova Assistant',Bot],['settings','Settings',Settings],...(user?.role==='admin'?[['admin','Admin Panel',Users] as any]:[])];
 const mediumRisk=dash.medium_risk??scans.filter(r=>r.risk.toLowerCase()==='medium').length;
 const distTotal=Math.max(1,dash.low_risk+mediumRisk+dash.high_risk);
 const trend=Array.from({length:7},(_,i)=>{const d=new Date();d.setHours(0,0,0,0);d.setDate(d.getDate()-(6-i));const next=new Date(d);next.setDate(next.getDate()+1);const day=scans.filter(r=>{const t=new Date(r.created_at).getTime();return t>=d.getTime()&&t<next.getTime()});return{label:d.toLocaleDateString(undefined,{weekday:'narrow'}),date:d.toLocaleDateString(),count:day.length,high:day.filter(r=>r.risk.toLowerCase()==='high').length}});
 const serverTrend=normalizeTrend(dash.trends??dash.trends_14d)??normalizeTrend(dash.last_30_days);
 const trendPoints:TrendPoint[]=serverTrend&&serverTrend.length?serverTrend:trend;
 const trendMax=Math.max(1,...trendPoints.map(x=>x.count));
 const byType=normalizeCounts(dash.by_type),recentByType=normalizeCounts(dash.recent_by_type);
 const notifications=Array.isArray(dash.notifications)?dash.notifications:null;
 const unreadCount=notifications?notifications.filter(n=>!(n.read??n.is_read)).length:0;
 if(!user)return <div className="auth-shell"><div className="auth-art"><div className="brand"><Shield/><span>AEGIS<span className="green">NOVA</span></span></div><div><p className="eyebrow">DEFENSIVE SECURITY INTELLIGENCE</p><h1>See the risk.<br/><em>Understand the threat.</em></h1><p className="muted">A practical workspace for safer digital decisions.</p></div><div className="auth-foot">LOCAL MVP · PASSIVE ANALYSIS · PRIVACY FIRST</div></div>
 {authView==='auth'&&<form className="auth-card" onSubmit={auth}><div className="mini-brand"><Shield/> AEGISNOVA</div><p className="eyebrow">SECURE WORKSPACE</p><h2>{authMode==='login'?'Welcome back':'Create your account'}</h2><p className="muted">{authMode==='login'?'Sign in to continue to your security dashboard.':'Start with a personal defensive analysis workspace.'}</p>{authNotice&&<div className="success banner" role="status">{authNotice}</div>}{authMode==='register'&&<label>Full name<input required minLength={2} autoComplete="name" value={name} onChange={e=>setName(e.target.value)} placeholder="Your name"/></label>}<label>Email address<input type="email" required autoComplete="email" value={email} onChange={e=>setEmail(e.target.value)} placeholder="you@example.com"/></label><label>Password<input type="password" required autoComplete={authMode==='login'?'current-password':'new-password'} minLength={authMode==='register'?10:1} value={password} onChange={e=>setPassword(e.target.value)} placeholder={authMode==='register'?'At least 10 characters':'Your password'}/></label>{authMode==='login'&&mfaRequired&&<label>MFA code<input required autoFocus inputMode="numeric" autoComplete="one-time-code" value={mfaCode} onChange={e=>setMfaCode(e.target.value)} placeholder="6-digit code or recovery code" aria-describedby="mfa-hint"/><small className="field-hint" id="mfa-hint">From your authenticator app. Recovery codes also work here.</small></label>}{error&&<div className="error" role="alert">{error}</div>}<button className="primary full" disabled={busy} aria-busy={busy}>{busy?'Please wait…':authMode==='login'?(mfaRequired?'Verify & sign in':'Sign in'):'Create account'} <ChevronRight size={17}/></button>{authMode==='login'&&<p className="switch"><button type="button" onClick={()=>{setAuthView('forgot');setError('');setAuthNotice('')}}>Forgot your password?</button></p>}<p className="switch">{authMode==='login'?"New to AegisNova?":"Already registered?"} <button type="button" onClick={()=>{setAuthMode(authMode==='login'?'register':'login');setError('');setMfaRequired(false);setMfaCode('')}}>{authMode==='login'?'Create account':'Sign in'}</button></p><div className="safe-note"><LockKeyhole size={14}/> Passwords are securely hashed on the server.</div></form>}
 {authView==='forgot'&&<form className="auth-card" onSubmit={requestReset}><div className="mini-brand"><Shield/> AEGISNOVA</div><p className="eyebrow">PASSWORD RESET</p><h2>Reset your password</h2><p className="muted">Enter your account email. If an account exists, reset instructions will be sent.</p>{authNotice&&<div className="success banner" role="status">{authNotice}</div>}<label>Email address<input type="email" required autoComplete="email" value={email} onChange={e=>setEmail(e.target.value)} placeholder="you@example.com"/></label>{error&&<div className="error" role="alert">{error}</div>}<button className="primary full" disabled={busy} aria-busy={busy}>{busy?'Sending…':'Send reset instructions'} <ChevronRight size={17}/></button><p className="switch"><button type="button" onClick={()=>{setAuthView('reset');setError('')}}>I already have a reset token</button></p><p className="switch"><button type="button" onClick={()=>{setAuthView('auth');setError('')}}>Back to sign in</button></p></form>}
 {authView==='reset'&&<form className="auth-card" onSubmit={confirmReset}><div className="mini-brand"><Shield/> AEGISNOVA</div><p className="eyebrow">PASSWORD RESET</p><h2>Choose a new password</h2><p className="muted">Paste the reset token from your email and set a new password (at least 10 characters).</p>{authNotice&&<div className="success banner" role="status">{authNotice}</div>}{devResetToken&&<div className="warning-note" role="status"><AlertTriangle size={16}/><span>Development server returned a reset token directly (no email sent): <code className="inline-code">{devResetToken}</code> It has been filled in below.</span></div>}<label>Reset token<input required autoComplete="off" value={resetToken} onChange={e=>setResetToken(e.target.value)} placeholder="Reset token"/></label><label>New password<input type="password" required autoComplete="new-password" minLength={10} value={newPassword} onChange={e=>setNewPassword(e.target.value)} placeholder="At least 10 characters"/></label>{error&&<div className="error" role="alert">{error}</div>}<button className="primary full" disabled={busy} aria-busy={busy}>{busy?'Updating…':'Set new password'} <ChevronRight size={17}/></button><p className="switch"><button type="button" onClick={()=>{setAuthView('auth');setError('')}}>Back to sign in</button></p></form>}
 </div>;
 return <div className="app-shell"><a className="skip-link" href="#main-content">Skip to content</a><aside className="sidebar"><div className="brand"><Shield/><span>AEGIS<span className="green">NOVA</span></span></div><div className="side-label">WORKSPACE</div><nav aria-label="Workspace">{nav.map(([id,label,Icon]:any)=><button key={id} className={`nav-item ${page===id?'active':''}`} aria-current={page===id?'page':undefined} onClick={()=>{setPage(id);setReport(null);setError('')}}><Icon size={17}/>{label}{page===id&&<span className="nav-dot"/>}</button>)}</nav><div className="side-bottom"><div className="status"><span className="pulse"/> API workspace <small>Connected session</small></div><div className="user-mini"><div className="avatar">{user.name.slice(0,1).toUpperCase()}</div><div><b>{user.name}</b><small>{user.role.toUpperCase()}</small></div><button type="button" title="Sign out" aria-label="Sign out" onClick={logout}><LogOut size={16}/></button></div></div></aside>
 <main className="main" id="main-content"><header className="topbar"><div><span className="crumb">AEGISNOVA /</span> <b>{page==='overview'?'OVERVIEW':page.toUpperCase()}</b></div><div className="top-actions"><span className="live"><i/> SYSTEM READY</span>{notifications!==null&&<button type="button" className="icon-btn bell-btn" onClick={()=>setPage('notifications')} title="Notifications" aria-label={`Notifications${unreadCount?`, ${unreadCount} unread`:''}`}><Bell size={16}/>{unreadCount>0&&<span className="bell-badge" aria-hidden="true">{unreadCount>99?'99+':unreadCount}</span>}</button>}<button type="button" className="icon-btn" onClick={refresh} disabled={dashLoading} title="Refresh" aria-label="Refresh dashboard" aria-busy={dashLoading}><RefreshCw size={16} className={dashLoading?'spin':undefined}/></button></div></header><div className="content">{error&&<div className="error banner" role="alert"><span>{error}</span><span className="banner-actions"><button type="button" onClick={refresh}>Retry</button><button type="button" aria-label="Dismiss error" onClick={()=>setError('')}>×</button></span></div>}{notice&&<div className="success banner" role="status"><span>{notice}</span><button type="button" aria-label="Dismiss message" onClick={()=>setNotice('')}>×</button></div>}
 {page==='overview'&&<><div className="page-head"><div><p className="eyebrow">DEFENSE OPERATIONS</p><h1>Security overview<span className="green">.</span></h1><p className="muted">Welcome back, {user.name}. {dashLoading?'Loading your analysis activity…':'Here is your analysis activity.'}</p></div><div className="date-chip"><Activity size={15}/> PERSONAL WORKSPACE</div></div><div className="stats stats-4"><Stat label="TOTAL ANALYSES" value={dash.total_scans} icon={<Terminal/>}/><Stat label="HIGH RISK FLAGS" value={dash.high_risk} icon={<AlertTriangle/>}/><Stat label="MEDIUM RISK FLAGS" value={mediumRisk} icon={<AlertTriangle/>}/><Stat label="LOW RISK RESULTS" value={dash.low_risk} icon={<CheckCircle2/>}/></div><div className="dash-panels"><div className="panel"><p className="eyebrow">RISK DISTRIBUTION</p><h3>Where your results land</h3><div className="dist-bar" role="img" aria-label={`Risk distribution: ${dash.low_risk} low, ${mediumRisk} medium, ${dash.high_risk} high`}><span className="dist-low" style={{width:`${dash.low_risk/distTotal*100}%`}}/><span className="dist-medium" style={{width:`${mediumRisk/distTotal*100}%`}}/><span className="dist-high" style={{width:`${dash.high_risk/distTotal*100}%`}}/></div><div className="dist-legend"><span>Low: {dash.low_risk}</span><span>Medium: {mediumRisk}</span><span>High: {dash.high_risk}</span></div>{dash.total_scans===0&&<p className="muted">No analyses yet — run a check and your distribution will appear here.</p>}</div><div className="panel"><p className="eyebrow">{serverTrend&&serverTrend.length?'SERVER TREND':'LAST 7 DAYS'}</p><h3>Analysis trend</h3>{dashLoading&&dash.total_scans===0?<p className="muted" role="status">Loading your activity…</p>:<><div className="trend" role="img" aria-label={`Analyses per period: ${trendPoints.map(d=>`${d.label} ${d.count}`).join(', ')}`}>{trendPoints.map((d,i)=><div className="trend-col" key={i} title={`${d.label}: ${d.count} analyses, ${d.high} high risk`}><span className="trend-count">{d.count||''}</span><div className="trend-bar" style={{height:`${Math.max(4,d.count/trendMax*100)}%`}}>{d.high>0&&<span className="trend-high" style={{height:`${d.high/Math.max(1,d.count)*100}%`}}/>}</div><small>{d.label}</small></div>)}</div><p className="muted">{serverTrend&&serverTrend.length?'Trend returned by the server.':'From your loaded scan history.'} Red marks the high-risk share of each period.{typeof dash.avg_score==='number'&&dash.total_scans>0?` Average heuristic score: ${dash.avg_score}/100.`:''}</p></>}</div></div>
 {(byType.length>0||recentByType.length>0||notifications!==null)&&<div className="dash-panels">{byType.length>0&&<CountBars title="Analyses by type" eyebrow="BY TYPE" rows={byType}/>}{recentByType.length>0&&<CountBars title="Recent analyses by type" eyebrow="RECENT BY TYPE" rows={recentByType}/>}{notifications!==null&&<div className="panel"><p className="eyebrow">NOTIFICATIONS</p><h3>{unreadCount?`${unreadCount} unread`:'All caught up'}</h3><NotificationList items={notifications.slice(0,4)}/>{notifications.length>4&&<button type="button" className="text-btn" onClick={()=>setPage('notifications')}>View all {notifications.length} <ChevronRight size={15}/></button>}</div>}</div>}<div className="section-title"><div><p className="eyebrow">ANALYSIS TOOLS</p><h2>Choose a security check</h2></div></div><div className="tool-grid"><Tool icon={<Globe/>} title="URL risk analysis" desc="Inspect URL structure and common phishing indicators." onClick={()=>setPage('url')}/><Tool icon={<Mail/>} title="Email phishing analysis" desc="Review message text for common social-engineering signals." onClick={()=>setPage('email')}/><Tool icon={<FileSearch/>} title="File hash lab" desc="Calculate SHA-256 and inspect basic file indicators." onClick={()=>setPage('file')}/><Tool icon={<Network/>} title="Network scope validator" desc="Validate IP/CIDR scope before an authorized assessment." onClick={()=>setPage('network')}/><Tool icon={<Radar/>} title="Threat intelligence" desc="Look up a domain, URL or file hash against configured intel sources." onClick={()=>setPage('threat')}/></div><div className="section-title"><div><p className="eyebrow">RECENT ACTIVITY</p><h2>Latest analyses</h2></div><button className="text-btn" onClick={()=>setPage('history')}>View history <ChevronRight size={15}/></button></div><HistoryTable rows={dash.recent} onOpen={openReport} onDownload={downloadReport} downloading={downloading} loading={dashLoading}/></>}
 {page==='url'&&<Analyzer title="URL risk analyzer" eyebrow="WEB INDICATOR REVIEW" desc="Review URL structure for suspicious patterns. AegisNova does not open the submitted URL or contact its host." icon={<Globe/>}><form onSubmit={e=>{e.preventDefault();run(()=>api.url(url))}}><label>URL to inspect<input type="url" inputMode="url" autoComplete="off" value={url} onChange={e=>setUrl(e.target.value)} placeholder="https://example.com/login" required/></label><button className="primary" disabled={busy}>{busy?'Analyzing…':'Analyze URL'} <ChevronRight size={16}/></button></form><div className="privacy-note">No outbound request is made · No page content is fetched · Heuristic assessment only</div></Analyzer>}
 {page==='email'&&<Analyzer title="Phishing email analyzer" eyebrow="SOCIAL ENGINEERING REVIEW" desc="Paste suspicious message text. Avoid including passwords, OTPs, or personal information."><form onSubmit={e=>{e.preventDefault();run(()=>api.email(emailText))}}><label>Message content<textarea rows={9} value={emailText} onChange={e=>setEmailText(e.target.value)} placeholder="Paste email subject and body here…" required minLength={10}/></label><button className="primary" disabled={busy}>{busy?'Analyzing…':'Analyze message'} <ChevronRight size={16}/></button></form><div className="privacy-note">Text-only indicators · Sender and headers are not verified</div></Analyzer>}
 {page==='file'&&<Analyzer title="File hash laboratory" eyebrow="LOCAL FILE INSPECTION" desc="Calculate a SHA-256 fingerprint and inspect simple executable indicators. Files are not executed or sent to external services."><form onSubmit={e=>{e.preventDefault();if(file&&file.size<=MAX_FILE_BYTES)run(()=>api.file(file));else if(file)setFileError('That file is over the 5 MB limit.')}}><label className="upload"><FileSearch size={25}/><b>{file?file.name:'Choose a file'}</b><small>Maximum size: 5 MB · Any file type · Local memory processing</small><input type="file" aria-describedby={fileError?'file-error':undefined} onChange={e=>pickFile(e.target.files?.[0]||null)}/></label>{fileError&&<p className="field-error" id="file-error" role="alert">{fileError}</p>}{file&&<div className="file-meta"><span>{file.name} · {(file.size/1024).toFixed(1)} KB{file.type?` · ${file.type}`:''}</span><button type="button" onClick={()=>pickFile(null)}>Remove file</button></div>}<button className="primary" disabled={busy||!file}>{busy?'Analyzing…':'Calculate hash & inspect'} <ChevronRight size={16}/></button></form><div className="privacy-note">File bytes are processed in memory and discarded after analysis.</div></Analyzer>}
 {page==='network'&&<Analyzer title="Network scope validator" eyebrow="AUTHORIZED ASSESSMENT PRE-CHECK" desc="Validate an IP address or CIDR range and view its size. This tool sends no packets and performs no host discovery."><form onSubmit={e=>{e.preventDefault();run(()=>api.network(scope))}}><label>Authorized scope<input value={scope} onChange={e=>setScope(e.target.value)} placeholder="192.168.1.0/24" required/></label><div className="warning-note"><AlertTriangle size={16}/> Only enter assets you own or have explicit written permission to assess.</div><button className="primary" disabled={busy}>{busy?'Validating…':'Validate scope'} <ChevronRight size={16}/></button></form></Analyzer>}
 {page==='learn'&&<LearningCenter/>}
 {page==='assistant'&&<AssistantPanel report={report} dash={dash} scans={scans} mediumRisk={mediumRisk} go={setPage}/>}
 {page==='threat'&&<ThreatIntelPanel/>}
 {page==='settings'&&<SettingsPanel user={user} onSignedOut={logout} go={setPage}/>}
 {page==='notifications'&&<><div className="page-head"><div><p className="eyebrow">ALERTS</p><h1>Notifications<span className="green">.</span></h1><p className="muted">Notifications returned by the server for your account.</p></div><button type="button" className="secondary" onClick={refresh} disabled={dashLoading}><RefreshCw size={15}/> Refresh</button></div><div className="panel">{dashLoading?<p className="muted" role="status">Loading notifications…</p>:notifications===null?<div className="empty">This server does not return notifications yet, so there is nothing to show here.</div>:<NotificationList items={notifications}/>}</div></>}
 {page==='history'&&<><div className="page-head"><div><p className="eyebrow">YOUR ACTIVITY</p><h1>Scan history<span className="green">.</span></h1><p className="muted">Your latest 100 saved analysis records.</p></div></div><HistoryTable rows={scans} onOpen={openReport} onDownload={downloadReport} downloading={downloading} loading={dashLoading}/></>}
 {page==='report'&&report&&<><div className="page-head"><div><p className="eyebrow">ANALYSIS REPORT · #{report.id}</p><h1>Findings<span className="green">.</span></h1><p className="muted">{report.subject}</p></div><div className="head-actions"><button type="button" className="secondary" disabled={downloading===`${report.id}-json`} aria-busy={downloading===`${report.id}-json`} onClick={()=>downloadReport(report.id,'json')}><Download size={16}/> {downloading===`${report.id}-json`?'Preparing…':'JSON report'}</button><button type="button" className="secondary" disabled={downloading===`${report.id}-pdf`} aria-busy={downloading===`${report.id}-pdf`} onClick={()=>downloadReport(report.id,'pdf')}><FileText size={16}/> {downloading===`${report.id}-pdf`?'Preparing…':'PDF report'}</button><button type="button" className="secondary" onClick={exportReport}><Download size={16}/> Local JSON</button></div></div><ResultCard report={report}/></>}
 {page==='admin'&&<AdminPanel load={async()=>{try{setAdmin(await api.admin())}catch(e){setError((e as Error).message)}}} data={admin}/>}
 <footer>AEGISNOVA <span>DEFENSIVE INTELLIGENCE WORKSPACE</span><span>Results are heuristic, not a guarantee of safety.</span></footer></div></main><nav className="mobile-nav" aria-label="Workspace">{([['overview','Overview',Activity],['threat','Threat',Radar],['learn','Learn',BookOpen],['history','History',History],['settings','Settings',Settings]] as any).map(([id,label,Icon]:any)=><button type="button" key={id} className={page===id?'active':''} aria-current={page===id?'page':undefined} onClick={()=>{setPage(id);setError('')}}><Icon size={19}/><span>{label}</span></button>)}</nav>{report&&page!=='report'&&<button className="floating-result" onClick={()=>setPage('report')}>Latest report <ChevronRight size={16}/></button>}</div>
}
function Stat({label,value,icon}:any){return <div className="stat"><div className="stat-top">{label}{icon}</div><strong>{value}</strong><small>YOUR ACCOUNT</small></div>}
function Tool({icon,title,desc,onClick}:any){return <button className="tool-card" onClick={onClick}><div className="tool-icon">{icon}</div><h3>{title}</h3><p>{desc}</p><span>OPEN TOOL <ChevronRight size={14}/></span></button>}
function Analyzer({title,eyebrow,desc,icon,children}:any){return <><div className="page-head"><div><p className="eyebrow">{eyebrow}</p><h1>{title}<span className="green">.</span></h1><p className="muted">{desc}</p></div>{icon&&<div className="large-icon">{icon}</div>}</div><div className="analyzer-layout"><div className="panel form-panel">{children}</div><div className="panel side-info"><p className="eyebrow">NOVA ASSIST</p><h3>Evidence first.<br/><em>Always.</em></h3><p className="muted">Nova explains the indicators returned by the analysis rules. Assistant replies are labelled AI (with provider) or rule-based fallback, so you always know which answered.</p><div className="side-rule"/><div className="side-line"><Shield size={16}/> Privacy-conscious processing</div><div className="side-line"><Activity size={16}/> Transparent heuristic signals</div><div className="side-line"><LockKeyhole size={16}/> Protected personal reports</div></div></div></>}
function ResultCard({report}: {report:Report}){return <div className="panel result-panel"><div className="result-head"><div><p className="eyebrow">RISK ASSESSMENT</p><h2>{report.type.toUpperCase()} ANALYSIS</h2></div><span className={`risk ${report.risk.toLowerCase()}`}>{report.risk} RISK</span></div><div className="score-row"><strong>{report.score}<small>/100</small></strong><div><b>Heuristic indicator score</b><p className="muted">Higher scores mean more configured indicators matched; this is not a probability.</p></div></div><div className="result-block"><h3>Observed indicators</h3>{(report.findings||[]).map((f,i)=><div className="finding" key={i}><AlertTriangle size={15}/>{f}</div>)}</div><div className="result-block"><h3>Nova explanation</h3><p className="muted">{report.summary}</p></div>{report.metadata&&Object.keys(report.metadata).length>0&&<div className="result-block"><h3>Technical metadata</h3><pre>{JSON.stringify(report.metadata,null,2)}</pre></div>}</div>}
function HistoryTable({rows,onOpen,onDownload,downloading,loading}:any){
 return <div className="panel table-panel"><div className="table-head"><span>TYPE / SUBJECT</span><span>RISK</span><span>SCORE</span><span>DATE</span><span>EXPORT</span><span/></div>
 {loading&&rows.length===0?<div className="empty" role="status">Loading your analyses…</div>
 :rows.length===0?<div className="empty">No analyses yet. Choose a tool to create your first report.</div>
 :rows.map((r:Report)=><div className="table-row" key={r.id}>
   <button type="button" className="row-open" onClick={()=>onOpen(r.id)} aria-label={`Open ${r.type} report for ${r.subject}`}><b>{r.type.toUpperCase()}</b><small>{r.subject}</small></button>
   <span><i className={`risk-dot ${r.risk.toLowerCase()}`}/>{r.risk}</span><span>{r.score}/100</span>
   <span>{r.created_at?new Date(r.created_at).toLocaleDateString():'—'}</span>
   <span className="row-actions">
     <button type="button" className="icon-btn" disabled={downloading===`${r.id}-json`} aria-busy={downloading===`${r.id}-json`} title="Download JSON report" aria-label={`Download JSON report ${r.id}`} onClick={()=>onDownload?.(r.id,'json')}><Download size={14}/></button>
     <button type="button" className="icon-btn" disabled={downloading===`${r.id}-pdf`} aria-busy={downloading===`${r.id}-pdf`} title="Download PDF report" aria-label={`Download PDF report ${r.id}`} onClick={()=>onDownload?.(r.id,'pdf')}><FileText size={14}/></button>
   </span>
   <ChevronRight size={16} aria-hidden="true"/>
 </div>)}</div>;
}
function AdminPanel({load,data}:any){
 const [health,setHealth]=useState<any>(undefined); // undefined=loading, null=unavailable
 const [healthError,setHealthError]=useState('');
 const loadHealth=async()=>{setHealth(undefined);setHealthError('');try{setHealth(await api.adminHealth())}catch(e){setHealth(null);setHealthError(e instanceof ApiError&&e.unavailable?'Admin health endpoint is not available on this server yet.':(e as Error).message)}};
 useEffect(()=>{load();loadHealth()},[]); // eslint-disable-line
 const accounts=Array.isArray(data?.accounts)?data.accounts:[];
 return <><div className="page-head"><div><p className="eyebrow">SYSTEM ADMINISTRATION</p><h1>Admin panel<span className="green">.</span></h1><p className="muted">Platform-wide account and analysis overview.</p></div><button type="button" className="secondary" onClick={()=>{load();loadHealth()}}><RefreshCw size={15}/> Refresh</button></div>
 {data?<><div className="stats"><Stat label="REGISTERED USERS" value={data.users??'—'} icon={<Users/>}/><Stat label="TOTAL SCANS" value={data.scans??'—'} icon={<Activity/>}/><Stat label="HIGH RISK FLAGS" value={data.high_risk_scans??'—'} icon={<AlertTriangle/>}/></div>
 <div className="panel"><p className="eyebrow">SYSTEM HEALTH</p><h3>Backend health</h3>
 {health===undefined?<p className="muted" role="status">Checking admin health…</p>
 :health===null?<p className="muted" role="status">{healthError||'Health information is unavailable.'}</p>
 :<KeyValues data={health}/>}</div>
 <div className="panel table-panel" style={{marginTop:15}}><h3 style={{padding:'18px 20px 4px'}}>Recent accounts</h3>
 {accounts.length===0?<div className="empty">No accounts returned.</div>
 :accounts.map((u:any)=><div className="account-row" key={u.id}><b>{u.name}</b><span>{u.email}</span><span className="role">{u.role}{u.is_active===false?' · DISABLED':''}</span></div>)}</div></>
 :<div className="panel empty" role="status">Loading admin overview…</div>}</>;
}

/* ---------- shared helpers for server-shaped data ---------- */
const SENSITIVE_KEY=/password|secret|token|api[_-]?key|private|credential/i;
function redact(value:any):any{
 if(Array.isArray(value))return value.map(redact);
 if(value&&typeof value==='object')return Object.fromEntries(Object.entries(value).map(([k,v])=>[k,SENSITIVE_KEY.test(k)?'[redacted]':redact(v)]));
 return value;
}
function prettyLabel(key:string){return key.replace(/[_-]+/g,' ').replace(/\b\w/g,c=>c.toUpperCase())}
function KeyValues({data}:{data:any}){
 if(!data||typeof data!=='object')return <p className="muted">{String(data??'No data returned.')}</p>;
 const entries=Object.entries(data).filter(([k])=>!SENSITIVE_KEY.test(k));
 if(!entries.length)return <p className="muted">No displayable fields returned.</p>;
 return <dl className="kv-list">{entries.map(([k,v])=><div className="kv-row" key={k}><dt>{prettyLabel(k)}</dt><dd>{v===null||v===undefined?'—':typeof v==='boolean'?(v?'Yes':'No'):typeof v==='object'?<code className="inline-code">{JSON.stringify(redact(v))}</code>:String(v)}</dd></div>)}</dl>;
}
function normalizeCounts(input:any):{label:string;count:number}[]{
 if(!input)return [];
 if(Array.isArray(input))return input.map((x:any)=>({label:String(x?.type??x?.name??x?.label??'Unknown'),count:Number(x?.count??x?.total??x?.value??0)})).filter(x=>Number.isFinite(x.count));
 if(typeof input==='object')return Object.entries(input).map(([label,count])=>({label,count:Number(count)})).filter(x=>Number.isFinite(x.count));
 return [];
}
function normalizeTrend(input:any):TrendPoint[]|null{
 if(!input)return null;
 const point=(label:any,count:any,high:any):TrendPoint=>({label:String(label??''),count:Number(count)||0,high:Number(high)||0});
 if(Array.isArray(input)){
   if(!input.length)return null;
   return input.slice(-30).map((x:any)=>{
     if(typeof x==='number')return point('',x,0);
     const raw=String(x?.date??x?.label??x?.day??'');
     const d=raw?new Date(raw):null;
     const label=d&&!Number.isNaN(d.getTime())?d.toLocaleDateString(undefined,{month:'short',day:'numeric'}):raw;
     return point(label,x?.count??x?.scans??x?.total??x?.value,x?.high_risk??x?.high);
   });
 }
 if(typeof input==='object'){
   const entries=Object.entries(input);
   if(!entries.length)return null;
   return entries.slice(-30).map(([k,v]:any)=>point(k,typeof v==='object'?(v?.count??v?.scans??v?.total):v,typeof v==='object'?(v?.high_risk??v?.high):0));
 }
 return null;
}
function CountBars({title,eyebrow,rows}:{title:string;eyebrow:string;rows:{label:string;count:number}[]}){
 const max=Math.max(1,...rows.map(r=>r.count));
 const sorted=[...rows].sort((a,b)=>b.count-a.count);
 return <div className="panel"><p className="eyebrow">{eyebrow}</p><h3>{title}</h3>
 {sorted.length===0?<p className="muted">Nothing recorded yet.</p>
 :<div className="count-bars">{sorted.map(r=><div className="count-row" key={r.label}><span className="count-label">{r.label}</span><span className="count-track" role="img" aria-label={`${r.label}: ${r.count}`}><span className="count-fill" style={{width:`${Math.max(2,r.count/max*100)}%`}}/></span><b>{r.count}</b></div>)}</div>}</div>;
}
function NotificationList({items}:{items:NotificationItem[]}){
 if(!items.length)return <div className="empty">No notifications.</div>;
 return <ul className="notification-list">{items.map((n,i)=>{
   const unread=!(n.read??n.is_read);
   const when=n.created_at?new Date(n.created_at):null;
   return <li key={n.id??i} className={`notification ${unread?'unread':''}`}>
     <Bell size={15} aria-hidden="true"/>
     <div><b>{n.title||'Notification'}{unread&&<span className="unread-tag">NEW</span>}</b>
     {(n.message||n.body)&&<p>{String(n.message||n.body)}</p>}
     <small>{[n.severity||n.level,when&&!Number.isNaN(when.getTime())?when.toLocaleString():null].filter(Boolean).join(' · ')}</small></div>
   </li>})}</ul>;
}
async function copyText(text:string):Promise<boolean>{
 try{await navigator.clipboard.writeText(text);return true}catch{return false}
}


/* ---------- Threat Intelligence ---------- */
const TI_KINDS=[['domain','Domain'],['url','URL'],['hash','File hash']] as const;
function ThreatIntelPanel(){
 const [status,setStatus]=useState<any>(undefined); // undefined=loading, null=unavailable
 const [statusError,setStatusError]=useState('');
 const [kind,setKind]=useState<string>('domain'),[value,setValue]=useState('');
 const [busy,setBusy]=useState(false),[error,setError]=useState(''),[result,setResult]=useState<any>(null);
 const [history,setHistory]=useState<{kind:string;value:string;verdict:string}[]>([]);
 const loadStatus=async()=>{setStatus(undefined);setStatusError('');try{setStatus(await api.threatIntelStatus())}catch(e){setStatus(null);setStatusError(e instanceof ApiError&&e.unavailable?'Threat intelligence is not available on this server yet. Lookups will fail until the backend route is deployed.':(e as Error).message)}};
 useEffect(()=>{loadStatus()},[]);
 const lookup=async(e:FormEvent)=>{e.preventDefault();const v=value.trim();if(!v)return;setBusy(true);setError('');setResult(null);
  try{const d=await api.threatIntelLookup(kind,v);setResult(d);
   const verdict=String(d?.verdict??d?.risk??d?.status??d?.reputation??'Result received');
   setHistory(h=>[{kind,value:v,verdict},...h].slice(0,8));
  }catch(err){setError(err instanceof ApiError&&err.unavailable?'Threat-intel lookup is not available on this server yet.':(err as Error).message)}
  finally{setBusy(false)}};
 const findings:Array<unknown>=Array.isArray(result?.findings)?result.findings:Array.isArray(result?.indicators)?result.indicators:[];
 const sources:Array<unknown>=Array.isArray(result?.sources)?result.sources:Array.isArray(result?.providers)?result.providers:[];
 return <><div className="page-head"><div><p className="eyebrow">THREAT INTELLIGENCE</p><h1>Intel lookup<span className="green">.</span></h1><p className="muted">Check an indicator against the intel sources configured on the server. Results show exactly what the server returns — no verdict is invented here.</p></div><div className="large-icon"><Radar/></div></div>
 <div className="dash-panels">
  <div className="panel form-panel"><p className="eyebrow">LOOKUP</p><h3>Check an indicator</h3>
   <form onSubmit={lookup}>
    <label>Indicator type<select value={kind} onChange={e=>setKind(e.target.value)}>{TI_KINDS.map(([v,l])=><option key={v} value={v}>{l}</option>)}</select></label>
    <label>Value<input required autoComplete="off" spellCheck={false} value={value} onChange={e=>setValue(e.target.value)} placeholder={kind==='url'?'https://example.com/path':kind==='hash'?'MD5, SHA-1 or SHA-256 hex hash':'example.com'}/></label>
    {error&&<div className="error banner" role="alert"><span>{error}</span></div>}
    <button className="primary" disabled={busy||!value.trim()} aria-busy={busy}>{busy?'Looking up…':'Run lookup'} <ChevronRight size={16}/></button>
   </form>
   <div className="privacy-note">The indicator is sent to your AegisNova server, which queries its configured sources. Do not submit passwords, OTPs or private data.</div>
   {history.length>0&&<><h3 style={{marginTop:22}}>This session</h3><ul className="mini-list">{history.map((h,i)=><li key={i}><b>{h.kind.toUpperCase()}</b><span>{h.value}</span><small>{h.verdict}</small></li>)}</ul></>}
  </div>
  <div className="panel"><p className="eyebrow">SOURCE STATUS</p><h3>Configured sources</h3>
   {status===undefined?<p className="muted" role="status">Checking threat-intel status…</p>
   :status===null?<><p className="muted" role="status">{statusError}</p><button type="button" className="secondary" onClick={loadStatus}><RefreshCw size={15}/> Retry status check</button></>
   :<KeyValues data={status}/>}
  </div>
 </div>
 {busy&&<div className="panel empty" role="status">Querying intel sources…</div>}
 {!busy&&result&&<div className="panel result-panel" aria-live="polite"><div className="result-head"><div><p className="eyebrow">LOOKUP RESULT</p><h2>{String(result.kind??kind).toUpperCase()} · {String(result.value??value)}</h2></div>
  {(result.verdict||result.risk)&&<span className={`risk ${String(result.verdict??result.risk).toLowerCase().includes('high')||String(result.verdict??result.risk).toLowerCase().includes('malicious')?'high':String(result.verdict??result.risk).toLowerCase().includes('medium')||String(result.verdict??result.risk).toLowerCase().includes('suspicious')||String(result.verdict??result.risk).toLowerCase().includes('unknown')?'medium':''}`}>{String(result.verdict??result.risk).toUpperCase()}</span>}</div>
  {typeof result.score==='number'&&<div className="score-row"><strong>{result.score}<small>/100</small></strong><div><b>Server-reported score</b><p className="muted">As returned by the intel source; not a probability.</p></div></div>}
  {(result.summary||result.message)&&<div className="result-block"><h3>Summary</h3><p className="muted">{String(result.summary??result.message)}</p></div>}
  {findings.length>0&&<div className="result-block"><h3>Findings</h3>{findings.map((f,i)=><div className="finding" key={i}><AlertTriangle size={15}/>{typeof f==='string'?f:JSON.stringify(redact(f))}</div>)}</div>}
  {sources.length>0&&<div className="result-block"><h3>Sources</h3><ul className="mini-list">{sources.map((src:any,i)=><li key={i}><b>{typeof src==='string'?src:String(src?.name??src?.provider??'Source')}</b>{typeof src==='object'&&src!==null&&<small>{[src?.verdict,src?.status,src?.detail].filter(Boolean).join(' · ')}</small>}</li>)}</ul></div>}
  <div className="result-block"><h3>Raw server response</h3><pre>{JSON.stringify(redact(result),null,2)}</pre></div>
 </div>}
 {!busy&&!result&&!error&&<div className="panel empty">No lookup yet. Enter an indicator above to see what the configured sources report.</div>}
 </>;
}

/* ---------- Settings: MFA, sessions, password reset ---------- */
function SettingsPanel({user,onSignedOut,go}:any){
 const [msg,setMsg]=useState(''),[err,setErr]=useState('');
 const [mfaBusy,setMfaBusy]=useState(''),[setup,setSetup]=useState<any>(null),[enableCode,setEnableCode]=useState(''),[recoveryCodes,setRecoveryCodes]=useState<string[]>([]);
 const [disablePassword,setDisablePassword]=useState(''),[disableCode,setDisableCode]=useState('');
 const [sessions,setSessions]=useState<any>(undefined),[sessionsError,setSessionsError]=useState('');
 const [confirmLogoutAll,setConfirmLogoutAll]=useState(false);
 const [resetEmail,setResetEmail]=useState(user?.email||''),[resetToken,setResetToken]=useState(''),[resetPassword,setResetPassword]=useState(''),[devToken,setDevToken]=useState('');
 const unavailable=(e:unknown,what:string)=>e instanceof ApiError&&e.unavailable?`${what} is not available on this server yet.`:(e as Error).message;
 const loadSessions=async()=>{setSessions(undefined);setSessionsError('');try{const d=await api.sessions();setSessions(Array.isArray(d)?d:(d?.sessions??d))}catch(e){setSessions(null);setSessionsError(e instanceof ApiError&&e.unavailable?'This server does not list individual sessions. Signing out everywhere below still revokes all sessions.':(e as Error).message)}};
 useEffect(()=>{loadSessions()},[]);
 const startSetup=async()=>{setMfaBusy('setup');setErr('');setMsg('');setRecoveryCodes([]);try{setSetup(await api.mfaSetup())}catch(e){setErr(unavailable(e,'MFA setup'))}finally{setMfaBusy('')}};
 const enable=async(e:FormEvent)=>{e.preventDefault();setMfaBusy('enable');setErr('');setMsg('');try{const d=await api.mfaEnable(enableCode.trim());setRecoveryCodes(Array.isArray(d?.recovery_codes)?d.recovery_codes.map(String):[]);setSetup(null);setEnableCode('');setMsg('MFA is now enabled. Save your recovery codes somewhere safe — they may not be shown again.')}catch(x){setErr(unavailable(x,'MFA enable'))}finally{setMfaBusy('')}};
 const disable=async(e:FormEvent)=>{e.preventDefault();setMfaBusy('disable');setErr('');setMsg('');try{await api.mfaDisable(disablePassword,disableCode.trim());setDisablePassword('');setDisableCode('');setRecoveryCodes([]);setMsg('MFA has been disabled for your account.')}catch(x){setErr(unavailable(x,'MFA disable'))}finally{setMfaBusy('')}};
 const logoutAll=async()=>{setMfaBusy('logout');setErr('');try{await api.logoutAll();await onSignedOut()}catch(e){setErr(unavailable(e,'Sign out everywhere'));setMfaBusy('')}};
 const requestReset=async(e:FormEvent)=>{e.preventDefault();setMfaBusy('reset-request');setErr('');setMsg('');try{const d=await api.passwordResetRequest(resetEmail);const dev=typeof d?.dev_reset_token==='string'?d.dev_reset_token:'';setDevToken(dev);if(dev)setResetToken(dev);setMsg(d?.message||'If an account exists for that email, reset instructions have been sent.')}catch(x){setErr(unavailable(x,'Password reset'))}finally{setMfaBusy('')}};
 const confirmReset=async(e:FormEvent)=>{e.preventDefault();setMfaBusy('reset-confirm');setErr('');setMsg('');try{await api.passwordResetConfirm(resetToken.trim(),resetPassword);setResetToken('');setResetPassword('');setDevToken('');setMsg('Password updated. Other sessions may need to sign in again.')}catch(x){setErr(unavailable(x,'Password reset'))}finally{setMfaBusy('')}};
 const sessionRows=Array.isArray(sessions)?sessions:null;
 return <><div className="page-head"><div><p className="eyebrow">ACCOUNT</p><h1>Settings<span className="green">.</span></h1><p className="muted">Signed in as {user?.name} ({user?.email}) · {String(user?.role||'user').toUpperCase()}{typeof user?.mfa_enabled==='boolean'?` · MFA ${user.mfa_enabled?'enabled':'not enabled'}`:''}</p></div><div className="large-icon"><Settings/></div></div>
 {msg&&<div className="success banner" role="status"><span>{msg}</span><button type="button" aria-label="Dismiss message" onClick={()=>setMsg('')}>×</button></div>}
 {err&&<div className="error banner" role="alert"><span>{err}</span><button type="button" aria-label="Dismiss error" onClick={()=>setErr('')}>×</button></div>}
 <div className="settings-grid">
  <section className="panel form-panel" aria-labelledby="mfa-heading"><p className="eyebrow">TWO-FACTOR AUTHENTICATION</p><h3 id="mfa-heading"><KeyRound size={16}/> Authenticator MFA (TOTP)</h3>
   <p className="muted">Add a 6-digit authenticator code to sign-in. Setup shows a secret once — store it only in your authenticator app.</p>
   {!setup&&<button type="button" className="primary" disabled={mfaBusy==='setup'} aria-busy={mfaBusy==='setup'} onClick={startSetup}>{mfaBusy==='setup'?'Starting setup…':'Set up MFA'}</button>}
   {setup&&<div className="mfa-setup">
     {setup.secret&&<><label>Secret key<input readOnly value={String(setup.secret)} onFocus={e=>e.target.select()} aria-label="MFA secret key"/></label>
     <button type="button" className="secondary" onClick={async()=>setMsg(await copyText(String(setup.secret))?'Secret copied. Paste it into your authenticator app, then clear your clipboard.':'Copy failed — select the secret and copy it manually.')}>Copy secret</button></>}
     {setup.otpauth_uri&&<><label>Authenticator URI<input readOnly value={String(setup.otpauth_uri)} onFocus={e=>e.target.select()} aria-label="otpauth URI"/></label>
     <button type="button" className="secondary" onClick={async()=>setMsg(await copyText(String(setup.otpauth_uri))?'Authenticator URI copied.':'Copy failed — select the URI and copy it manually.')}>Copy otpauth URI</button></>}
     <form onSubmit={enable}><label>Code from your authenticator<input required autoComplete="one-time-code" inputMode="numeric" value={enableCode} onChange={e=>setEnableCode(e.target.value)} placeholder="6-digit code"/></label>
     <button className="primary" disabled={mfaBusy==='enable'} aria-busy={mfaBusy==='enable'}>{mfaBusy==='enable'?'Enabling…':'Enable MFA'}</button></form>
   </div>}
   {recoveryCodes.length>0&&<div className="recovery-box" role="status"><h4>Recovery codes — save these now</h4><ul>{recoveryCodes.map((c,i)=><li key={i}><code>{c}</code></li>)}</ul>
    <button type="button" className="secondary" onClick={async()=>setMsg(await copyText(recoveryCodes.join('\n'))?'Recovery codes copied. Store them offline.':'Copy failed — write the codes down manually.')}>Copy recovery codes</button></div>}
   <form onSubmit={disable} className="settings-subform"><h4>Disable MFA</h4>
    <label>Current password<input type="password" required autoComplete="current-password" value={disablePassword} onChange={e=>setDisablePassword(e.target.value)}/></label>
    <label>MFA or recovery code<input required autoComplete="one-time-code" value={disableCode} onChange={e=>setDisableCode(e.target.value)} placeholder="6-digit or recovery code"/></label>
    <button className="secondary danger-btn" disabled={mfaBusy==='disable'} aria-busy={mfaBusy==='disable'}>{mfaBusy==='disable'?'Disabling…':'Disable MFA'}</button></form>
  </section>
  <section className="panel form-panel" aria-labelledby="sessions-heading"><p className="eyebrow">SESSIONS</p><h3 id="sessions-heading">Signed-in sessions</h3>
   {sessions===undefined?<p className="muted" role="status">Loading sessions…</p>
   :sessionRows&&sessionRows.length>0?<ul className="mini-list">{sessionRows.map((sess:any,i:number)=><li key={sess?.id??i}><b>{String(sess?.device??sess?.user_agent??sess?.name??'Session')}</b><small>{[sess?.ip,sess?.current?'This device':null,sess?.last_seen_at||sess?.created_at?new Date(sess.last_seen_at||sess.created_at).toLocaleString():null].filter(Boolean).join(' · ')}</small></li>)}</ul>
   :<p className="muted" role="status">{sessionsError||'No active sessions were returned.'}</p>}
   <button type="button" className="secondary" onClick={loadSessions}><RefreshCw size={15}/> Refresh sessions</button>
   <div className="settings-subform"><h4>Sign out everywhere</h4><p className="muted">Revokes every session for this account, including this device. You will need to sign in again.</p>
   {!confirmLogoutAll?<button type="button" className="secondary danger-btn" onClick={()=>setConfirmLogoutAll(true)}><LogOut size={15}/> Sign out all sessions</button>
   :<div className="confirm-row"><button type="button" className="primary danger-solid" disabled={mfaBusy==='logout'} aria-busy={mfaBusy==='logout'} onClick={logoutAll}>{mfaBusy==='logout'?'Signing out…':'Yes, sign out everywhere'}</button><button type="button" className="secondary" onClick={()=>setConfirmLogoutAll(false)}>Cancel</button></div>}</div>
  </section>
  <section className="panel form-panel" aria-labelledby="reset-heading"><p className="eyebrow">PASSWORD</p><h3 id="reset-heading">Reset password</h3>
   <form onSubmit={requestReset}><label>Account email<input type="email" required autoComplete="email" value={resetEmail} onChange={e=>setResetEmail(e.target.value)}/></label>
   <button className="secondary" disabled={mfaBusy==='reset-request'} aria-busy={mfaBusy==='reset-request'}>{mfaBusy==='reset-request'?'Sending…':'Send reset instructions'}</button></form>
   {devToken&&<div className="warning-note" role="status"><AlertTriangle size={16}/><span>Development server returned a reset token directly (no email sent): <code className="inline-code">{devToken}</code> It has been filled in below.</span></div>}
   <form onSubmit={confirmReset} className="settings-subform"><label>Reset token<input required autoComplete="off" value={resetToken} onChange={e=>setResetToken(e.target.value)} placeholder="Token from your email"/></label>
   <label>New password<input type="password" required autoComplete="new-password" minLength={10} value={resetPassword} onChange={e=>setResetPassword(e.target.value)} placeholder="At least 10 characters"/></label>
   <button className="primary" disabled={mfaBusy==='reset-confirm'} aria-busy={mfaBusy==='reset-confirm'}>{mfaBusy==='reset-confirm'?'Updating…':'Set new password'}</button></form>
  </section>
  <section className="panel" aria-labelledby="notif-heading"><p className="eyebrow">ALERTS</p><h3 id="notif-heading">Notifications</h3>
   <p className="muted">Account notifications returned by the server appear on your overview and in the notifications view.</p>
   <button type="button" className="secondary" onClick={()=>go('notifications')}><Bell size={15}/> View notifications</button></section>
 </div></>;
}

type Lesson={id:string;title:string;minutes:number;summary:string;body:string[];quiz:{q:string;options:string[];answer:number;why:string}[]};
const LESSONS:Lesson[]=[
 {id:'phishing',title:'Phishing basics',minutes:4,summary:'Spot urgency, impersonation and credential traps before you click.',body:['Phishing works by pressure, not by technology: a message creates urgency ("account closing today"), impersonates a trusted sender, and pushes you to a page that harvests your password or OTP.','Check three things before acting: the real sender address (not just the display name), where links actually point (hover or long-press, never tap to find out), and whether the request is normal for that organisation. Banks and government offices do not ask for OTPs or full passwords by message.','If a message worries you, do not use its links or phone numbers. Open the official app or type the official website yourself, or call the number on your card. Then report/delete the message.'],quiz:[{q:'A message says your bank account closes today unless you verify via its link. Safest first step?',options:['Tap the link and check the page','Open the official bank app yourself instead','Reply asking if it is real'],answer:1,why:'Urgency plus a link is the classic trap. Reaching the bank through a route you chose removes the attacker from the path.'},{q:'Which detail is hardest for a phisher to fake convincingly?',options:['Display name','Logo and colours','The exact official domain you type yourself'],answer:2,why:'Names, logos and colours copy easily. A domain you type yourself goes where you intend.'},{q:'A caller claiming to be your bank asks for the OTP just sent to you. You should…',options:['Share it quickly so they can stop fraud','Never share it — hang up and call the bank yourself','Share only half of it'],answer:1,why:'OTPs authorise actions as you. Legitimate banks do not ask for them.'}]},
 {id:'url',title:'URL safety',minutes:3,summary:'Read a web address like an address: scheme, host, then path.',body:['In https://login.example.com@evil-site.test/path, the real host is evil-site.test — everything before the @ is decoration. Always find the true host: it is the part right before the first single slash after the scheme.','Watch for lookalikes (rnicrosoft, paypa1), extra subdomains (bank.secure-login.example.test), raw IP addresses, and unusual endings. A padlock (HTTPS) only means the connection is encrypted — a phishing site can have one too.','When in doubt, paste the URL into the AegisNova URL Analyzer first: it inspects structure passively and never opens the site.'],quiz:[{q:'In https://bank.example@evil.test/login, which site do you actually visit?',options:['bank.example','evil.test','Both, in sequence'],answer:1,why:'Text before @ is userinfo, not the host. The host is evil.test.'},{q:'A padlock icon proves…',options:['The site is trustworthy','The connection is encrypted','The owner is verified'],answer:1,why:'HTTPS encrypts traffic; it does not vouch for who runs the site.'},{q:'Which host is the real bank in this list?',options:['bank.com.secure-check.test','secure.bank.com','bank-com-login.test'],answer:1,why:'Subdomains sit left of the real domain: secure.bank.com belongs to bank.com.'}]},
 {id:'passwords',title:'Passwords & MFA',minutes:4,summary:'Unique passwords plus a second factor stop most account takeovers.',body:['Credential stuffing replays passwords leaked from one site against many others. A unique password per account means one breach cannot unlock the rest. A password manager makes uniqueness practical.','Length beats cleverness: a long passphrase of several random words is stronger and easier to type than a short complex string. Never reuse your email password anywhere — email resets everything else.','Turn on multi-factor authentication (MFA) everywhere it is offered, preferring an authenticator app or passkey over SMS. Keep backup codes offline, and treat unexpected MFA prompts as a warning sign, not something to approve.'],quiz:[{q:'Why is reusing one strong password everywhere risky?',options:['It wears out','One site leak unlocks every account','It is slower to type'],answer:1,why:'Attackers replay leaked credentials automatically across sites.'},{q:'Which password is generally strongest?',options:['P@ssw0rd!','correct-horse-battery-staple style long passphrase','Your date of birth with a symbol'],answer:1,why:'Length adds far more guessing resistance than a few symbols.'},{q:'You get MFA approval prompts you did not trigger. You should…',options:['Approve one to make them stop','Deny them and change your password','Ignore them forever'],answer:1,why:'Unprompted prompts often mean someone already has your password.'}]},
 {id:'files',title:'File safety',minutes:3,summary:'Extensions lie; hashes and caution do not.',body:['A file named invoice.pdf.exe is a program, not a document — Windows may hide the real extension. Turn on "show file extensions", and be suspicious of double extensions, .scr/.js/.iso attachments, and archives that ask you to disable security warnings.','A SHA-256 hash is a fingerprint: if the hash of a file you downloaded matches the hash the publisher lists, the file is unchanged. The AegisNova File Hash Lab computes it without executing the file.','Unexpected attachments deserve verification through a separate channel, even from people you know — their account may be compromised. When in doubt, do not open it; ask the sender another way.'],quiz:[{q:'"Report.pdf.exe" is actually…',options:['A PDF','An executable program','A compressed PDF'],answer:1,why:'The final extension decides the type: .exe is a program.'},{q:'A matching SHA-256 hash tells you…',options:['The file is safe','The file matches the published copy exactly','The sender is trustworthy'],answer:1,why:'Hashes prove integrity, not safety or sender identity.'},{q:'An unexpected invoice attachment arrives from a colleague. Best move?',options:['Open it quickly','Verify via another channel before opening','Forward it to the team'],answer:1,why:'Compromised accounts send believable attachments; out-of-band checks break the chain.'}]},
];
function normalizeLearningDone(d:any):string[]{
 if(!d)return [];
 const fromList=(list:any)=>Array.isArray(list)?list.map((x:any)=>typeof x==='string'?x:(x?.completed||x?.done||x?.status==='completed')?String(x?.lesson_slug??x?.lesson_id??x?.id??x?.slug??''):'' ).filter(Boolean):[];
 if(Array.isArray(d))return fromList(d);
 const direct=fromList(d.completed??d.done??d.completed_lessons);
 if(direct.length)return direct;
 const nested=fromList(d.lessons??d.items??d.progress);
 if(nested.length)return nested;
 if(d.progress&&typeof d.progress==='object')return Object.entries(d.progress).filter(([,v]:any)=>v===true||v?.completed||v?.done||v?.status==='completed').map(([k])=>k);
 return [];
}
function LearningCenter(){
 const [activeId,setActiveId]=useState(LESSONS[0].id);
 const [answers,setAnswers]=useState<Record<string,number>>({});
 const [done,setDone]=useState<string[]>(()=>{try{return JSON.parse(localStorage.getItem('aegisnova-learn-done')||'[]')}catch{return[]}});
 const [syncState,setSyncState]=useState<'loading'|'synced'|'local'>('loading');
 const [syncNote,setSyncNote]=useState('Loading saved progress…');
 useEffect(()=>{let live=true;(async()=>{
   try{const d=await api.learningProgress();if(!live)return;
     const serverDone=normalizeLearningDone(d);
     setDone(prev=>{const merged=[...new Set([...prev,...serverDone])];try{localStorage.setItem('aegisnova-learn-done',JSON.stringify(merged))}catch{}return merged});
     setSyncState('synced');setSyncNote('Progress syncs to your account on the server (and is cached in this browser).');
   }catch(e){if(!live)return;setSyncState('local');
     setSyncNote(e instanceof ApiError&&e.unavailable?'Server progress sync is not available on this deployment yet — progress is stored only in this browser.':'Could not load server progress — showing progress stored in this browser.');}
 })();return()=>{live=false}},[]);
 const lesson=LESSONS.find(l=>l.id===activeId)||LESSONS[0];
 const answered=lesson.quiz.filter((_,i)=>answers[`${lesson.id}-${i}`]!==undefined).length;
 const correct=lesson.quiz.filter((q,i)=>answers[`${lesson.id}-${i}`]===q.answer).length;
 const complete=answered===lesson.quiz.length;
 useEffect(()=>{if(complete&&correct===lesson.quiz.length&&!done.includes(lesson.id)){const next=[...done,lesson.id];setDone(next);try{localStorage.setItem('aegisnova-learn-done',JSON.stringify(next))}catch{}
   (async()=>{try{await api.saveLearningProgress({lesson_slug:lesson.id,completed:true,score:Math.round(correct/lesson.quiz.length*100)});setSyncState('synced');setSyncNote('Progress saved to your account on the server.')}
     catch(e){ // One shape fallback for strict/alternate schemas, then stay local.
       if(e instanceof ApiError&&(e.status===400||e.status===422)){try{await api.saveLearningProgress({lesson_id:lesson.id,completed:true,score:correct});setSyncState('synced');setSyncNote('Progress saved to your account on the server.');return}catch{}}
       setSyncState('local');setSyncNote(e instanceof ApiError&&e.unavailable?'Server progress sync is not available on this deployment yet — this completion is stored only in this browser.':'Server sync failed — this completion is stored only in this browser for now.');}})();
 }},[complete,correct,lesson.id]); // eslint-disable-line
 return <><div className="page-head"><div><p className="eyebrow">LEARNING CENTER</p><h1>Learn defense<span className="green">.</span></h1><p className="muted">Short static tutorials with a quick check — {done.length} of {LESSONS.length} lessons completed.</p><p className="muted" role="status" aria-busy={syncState==='loading'}>{syncNote}</p><div className="progress-track" role="progressbar" aria-label="Lessons completed" aria-valuemin={0} aria-valuemax={LESSONS.length} aria-valuenow={done.length}><span style={{width:`${LESSONS.length?done.length/LESSONS.length*100:0}%`}}/></div></div></div>
 <div className="learn-grid">{LESSONS.map(l=><button type="button" key={l.id} className={`lesson-card ${l.id===activeId?'active':''}`} aria-current={l.id===activeId?'true':undefined} onClick={()=>setActiveId(l.id)}><p className="eyebrow">{l.minutes} MIN{done.includes(l.id)?' · COMPLETED':''}</p><h3>{l.title}</h3><p>{l.summary}</p></button>)}</div>
 <div className="panel lesson-body"><p className="eyebrow">LESSON</p><h2>{lesson.title}</h2>{lesson.body.map((para,i)=><p key={i}>{para}</p>)}
 <h3>Quick check</h3>{lesson.quiz.map((q,i)=>{const key=`${lesson.id}-${i}`;const picked=answers[key];return <div className="quiz-q" key={key}><p><b>{i+1}.</b> {q.q}</p><div className="quiz-opts">{q.options.map((opt,j)=><button type="button" key={j} aria-pressed={picked===j} className={`quiz-opt ${picked!==undefined&&j===q.answer?'correct':picked===j?'wrong':''}`} onClick={()=>setAnswers(a=>({...a,[key]:j}))}>{opt}</button>)}</div>{picked!==undefined&&<p className="quiz-why" role="status">{picked===q.answer?'Correct. ':'Not quite. '}{q.why}</p>}</div>})}
 {complete&&<p className="quiz-why" role="status">Score: {correct}/{lesson.quiz.length}.{correct===lesson.quiz.length?' Lesson marked complete.':' Re-read the lesson and try the missed questions again.'}</p>}
 </div></>;
}
function AssistantPanel({report,dash,scans,mediumRisk,go}:any){
 const [input,setInput]=useState('');
 type Msg={role:string;text:string;label?:string};
 const greeting:Msg={role:'bot',label:'Nova Assist',text:'Ask me about your latest report, your risk summary, or what to do next. Each reply is labelled honestly: AI replies name their provider, and rule-based fallback replies say so.'};
 const [log,setLog]=useState<Msg[]>([greeting]);
 const [sending,setSending]=useState(false),[chatError,setChatError]=useState('');
 const answer=(raw:string)=>{
  const q=raw.toLowerCase();
  if(/(report|finding|result|explain)/.test(q)){
   if(!report)return 'You do not have a report open yet. Run a URL, email, file or network check first, then ask me to explain it — I will cite the exact findings the rules returned.';
   const top=(report.findings||[]).slice(0,3).map((f:string,i:number)=>`${i+1}. ${f}`).join('\n');
   return `Your open report is a ${report.type} analysis rated ${report.risk} risk (heuristic score ${report.score}/100 — an indicator count, not a probability).\nSubject: ${report.subject}\nTop findings:\n${top||'No indicators matched.'}\nSummary from the rules: ${report.summary}`;
  }
  if(/(next|do|action|safe|open|click)/.test(q)){
   if(report&&report.risk.toLowerCase()==='high')return 'With a high-risk result: do not open links or attachments from the source, do not enter credentials or OTPs, and reach the organisation through its official app/website or the number on your card instead. If you already clicked or shared a code, change that password now and enable MFA.';
   if(report&&report.risk.toLowerCase()==='medium')return 'With a medium-risk result: pause and verify through a separate channel before acting. Check the real sender/host carefully, and never enter an OTP because a message asked you to.';
   if(report)return 'This report matched few indicators, which is reassuring but never a guarantee. Normal caution still applies: verify unexpected requests through official channels.';
   return 'General next steps: verify unexpected requests through official channels, never share OTPs, use unique passwords with MFA, and run anything suspicious through the analyzers here before acting on it.';
  }
  if(/(summary|dashboard|stats|how many|risk)/.test(q))return `Your workspace so far: ${dash.total_scans} analyses — ${dash.high_risk} high risk, ${mediumRisk} medium risk, ${dash.low_risk} low risk. ${scans.length?`Your most recent check was a ${scans[0].type} analysis rated ${scans[0].risk}.`:'No saved scans loaded yet.'}`;
  if(/(learn|lesson|tutorial|phishing|password|mfa|file)/.test(q))return 'The Learning Center has short static tutorials on phishing, URL safety, passwords & MFA, and file safety, each with a 3-question check. Use the Learning Center item in the navigation — progress syncs to your account when the server supports it.';
  if(/(hello|hi|hey)/.test(q))return 'Hello. Ask me to explain your latest report, summarise your risk, or suggest next steps.';
  return 'I can only answer from AegisNova rules and your own workspace data — try "Explain my latest report", "What should I do next?", or "Summarise my risk". For anything else, the Learning Center covers the basics honestly, without pretending to be a live AI.';
 };
 const ask=async(text:string)=>{const t=text.trim();if(!t||sending)return;setInput('');setChatError('');
  const history=log.filter(m=>m!==greeting).slice(-12).map(m=>({role:m.role==='user'?'user':'assistant',content:m.text.slice(0,1000)}));
  setLog(l=>[...l,{role:'user',text:t}]);setSending(true);
  try{const d=await api.assistant(t,history);
   const mode=String(d?.mode??'').toLowerCase();const provider=d?.provider?String(d.provider):'';
   const isAi=mode==='ai'||mode==='llm'||mode==='model'||(!!provider&&mode!=='fallback'&&mode!=='rule-based');
   const label=isAi?`AI${provider?` · ${provider}`:''}`:`Fallback · rule-based${provider?` · ${provider}`:' (not a live AI model)'}`;
   const reply=typeof d?.reply==='string'&&d.reply?d.reply:typeof d?.message==='string'?d.message:'';
   if(!reply)throw new Error('Assistant returned an empty reply.');
   setLog(l=>[...l,{role:'bot',text:reply,label}]);
  }catch(e){
   // Honest offline fallback: local rules answer, clearly labelled.
   setChatError(e instanceof ApiError&&e.unavailable?'Server assistant is not available on this deployment yet — answered with the built-in rule-based fallback.':'Server assistant could not be reached — answered with the built-in rule-based fallback.');
   setLog(l=>[...l,{role:'bot',text:answer(t),label:'Offline fallback · rule-based (not a live AI model)'}]);
  }finally{setSending(false)}};
 return <><div className="page-head"><div><p className="eyebrow">NOVA ASSIST</p><h1>Assistant<span className="green">.</span></h1><p className="muted">Explanations grounded in your own results. Replies are labelled by source: AI replies name their provider; fallback replies are rule-based and say so — never dressed up as AI.</p></div>{log.length>1&&<button type="button" className="secondary" onClick={()=>{setLog([greeting]);setChatError('')}}>Clear chat</button>}</div>
 <div className="panel"><div className="chips">{['Explain my latest report','What should I do next?','Summarise my risk','Where can I learn more?'].map(q=><button type="button" className="chip" key={q} onClick={()=>ask(q)}>{q}</button>)}</div>
 <div className="assistant-log" aria-live="polite">{log.map((m,i)=><div key={i} className={`msg ${m.role}`}>{m.role==='bot'&&m.label&&<span className={`msg-label ${m.label.startsWith('AI')?'ai':'fallback'}`}>{m.label}</span>}{m.text}</div>)}{sending&&<div className="msg bot" role="status"><span className="msg-label fallback">Nova Assist</span>Thinking…</div>}</div>
 {chatError&&<div className="warning-note" role="status"><AlertTriangle size={16}/><span>{chatError}</span></div>}
 <form className="assistant-form" onSubmit={e=>{e.preventDefault();ask(input)}}><label className="sr-only" htmlFor="assistant-input">Ask Nova Assist</label><input id="assistant-input" value={input} onChange={e=>setInput(e.target.value)} placeholder="Ask about your report or next steps…" autoComplete="off" maxLength={1000} disabled={sending}/><button className="primary" type="submit" disabled={sending||!input.trim()} aria-busy={sending}>{sending?'Asking…':'Ask'}</button></form>
 <div className="privacy-note">Your message and recent chat history are sent to your AegisNova server assistant. Do not paste passwords or OTPs. · <button type="button" className="text-btn" onClick={()=>go('learn')}>Open the Learning Center</button></div></div></>;
}
