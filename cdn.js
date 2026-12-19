let store, original='', pollCDN, results, generation=0, poolConflict=false
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';')
const splitIPs=t=>[...new Set(t.trim().split(/[\s,，;；]+/).filter(Boolean))]
const isp={'':'通用',CT:'电信',CU:'联通',CM:'移动'}
const emptyPool=()=>({Name:'',Count:5,IPs:[],PinnedIPs:[],Carrier:'',SourceIP:'',RecommendationMode:'manual',Hours:0,MaxDelay:1200,MaxLoss:0.34,MinSpeed:0})
function poolFields(){
 const val=id=>$(id).value.trim()
 return {Name:val('poolName'),Count:+val('poolCount'),IPs:splitIPs(val('poolIPs')),PinnedIPs:splitIPs(val('pins')),Carrier:val('isp'),SourceIP:val('sourceIP'),RecommendationMode:val('poolMode'),Hours:+val('hours'),MaxDelay:+val('delay'),MaxLoss:+val('loss')/100,MinSpeed:+val('speed')}
}
async function poolRequest(Action,Profile){
 const seq=generation
 const current=()=>seq===generation&&$('poolRoot')
 const r=await fetch('/cdn',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({Action,Original:original,Profile,Version:store?.Version})})
 if(!r.ok){
  if(r.headers.get('X-CDN-Conflict')&&current()){
   const latest=await poolRequest('state')
   if(latest&&current()){
    syncPools(latest.Store)
    showJob(latest.Job)
    note('方案已更新，已同步最新内容。请检查后重试')
   }
   return
  }
  return responseError(r,current)
 }
 return r.json()
}
async function openPools(){
 const seq=++generation
 clearTimeout(pollCDN)
 results=undefined
 try{
  const data=await poolRequest('state')
  if(!data||seq!==generation||!$('poolRoot'))return
  store=data.Store
  editPool(store.Profiles.findIndex(p=>p.Name===store.Active))
  showJob(data.Job)
 }catch(e){if(seq===generation&&$('poolRoot'))note(e.message)}
}
function poolSummary(){
 const active=store.Profiles.find(x=>x.Name===store.Active)
 cdnCount=active.Count
 $('poolSummary').innerHTML=`<div class="flex"><h2>优选 IP 管理</h2><span>生效中 · ${esc(store.Active)}</span><b class="push">原始域名 + ${active.Count} 条 CDN</b></div>
 <p>对支持 CDN 的 XHTTP 443 线路追加优选节点，并保留各线路的原始域名。</p>
 <div class="flex">${(active.IPs||[]).slice(0,active.Count).map((ip,j)=>`<code>CDN ${j+1}　${esc(ip)}</code>`).join('')}</div>
 <small>${new Date(store.Updated*1000).toLocaleString()}　${esc(store.Message)}　${active.Hours?'每 '+active.Hours+' 小时更新':'定时更新关闭'}</small>
 ${poolConflict?'<p class="warn">方案在编辑期间发生变更。已保留你的修改，请核对后保存，或重新选择方案加载最新值。</p>':''}`
 $('choosePool').innerHTML='<option value="-1">新方案</option>'+store.Profiles.map((x,j)=>`<option value="${j}" ${original===x.Name?'selected':''}>${x.Name===store.Active?'● ':''}${esc(x.Name)} · ${isp[x.Carrier]}</option>`).join('')
 $('savePool').hidden=original===store.Active
 $('deletePool').hidden=!original||original===store.Active
}
function syncPools(next,submitted){
 if(!submitted&&store.Version===next.Version)return
 const before=submitted||store.Profiles.find(x=>x.Name===original)
 if(submitted){original=submitted.Name;poolConflict=false}
 const after=next.Profiles.find(x=>x.Name===original)
 store=next
 if(before&&!after){original='';poolConflict=true}
 if(before&&after){
  const draft=poolFields()
  // Refresh only fields that have not been edited since this snapshot.
  for(const [key,id] of Object.entries({IPs:'poolIPs',PinnedIPs:'pins',Count:'poolCount',Carrier:'isp',SourceIP:'sourceIP',RecommendationMode:'poolMode',Hours:'hours',MaxDelay:'delay',MaxLoss:'loss',MinSpeed:'speed'})){
   const old=JSON.stringify(before[key]??[]),v=after[key]??[],fresh=JSON.stringify(v),local=JSON.stringify(draft[key])
   if(old===fresh||local===fresh)continue
   if(local!==old||!$(id).validity.valid){poolConflict=true;continue}
   $(id).value=Array.isArray(v)?v.join('\n'):key==='MaxLoss'?+(v*100).toFixed(10):v
  }
 }
 poolSummary()
 poolPreview()
}
function editPool(i,duplicate=false){
 ++generation
 clearTimeout(pollCDN)
 const p=duplicate?poolFields():i<0?emptyPool():store.Profiles[i]
 original=duplicate?'':p.Name
 poolConflict=false
 const options=(o,v)=>Object.entries(o).map(([k,n])=>`<option value="${esc(k)}" ${v===k?'selected':''}>${esc(n)}</option>`).join('')
 $('poolRoot').innerHTML=`<section class="cdn-summary" id="poolSummary"></section>
 <section><div class="flex"><b>方案</b><select id="choosePool" style="flex:1" onchange="editPool(+this.value)"></select>
 <button onclick="editPool(-1)">新建</button><button onclick="editPool(+$('choosePool').value,true)">复制为新方案</button></div></section>
 <form id="poolForm" onsubmit="event.preventDefault();poolAction('apply')">
 <div class="grid"><section><h2>下发设置</h2>
 <div class="fields"><label>方案名称<input id="poolName" maxlength="32" required value="${esc(duplicate?p.Name+' 副本':p.Name)}"></label>
 <label>每个地区 CDN 数<input id="poolCount" required type="number" min="0" max="50" value="${p.Count}"></label>
 <label>运营商<select id="isp">${options(isp,p.Carrier)}</select></label></div>
 <label>候选 IP　<small id="ipNum"></small><textarea id="poolIPs" rows="6" placeholder="每行一个或逗号分隔，按顺序下发" spellcheck="false">${esc((p.IPs||[]).join('\n'))}</textarea></label>
 <div class="flex"><button type="button" onclick="normalizeIPs()">整理去重</button><button type="button" onclick="copy($('poolIPs').value)">复制 IP</button>
 <button type="button" onclick="$('ipFile').click()">导入 TXT</button><input id="ipFile" type="file" accept=".txt,text/plain" hidden onchange="readIPs(this)"></div>
 <label>固定保留的 IP<textarea id="pins" rows="2" placeholder="优先下发，测速和定时更新时保留">${esc((p.PinnedIPs||[]).join('\n'))}</textarea></label>
 <small>支持 Cloudflare 公网 IPv4。按列表顺序取前 N 个去重地址，保留项排在最前。数量设为 0 可仅保留原始域名。</small></section>
 <section><h2>推荐与测速</h2>
 <label>候选来源<select id="poolMode" onchange="poolPreview()">${options({manual:'手动列表 · NAS 测速',single:'单源推荐 · 麒麟优选',mixed:'多源推荐 · 麒麟 / WeTest / CFYes'},p.RecommendationMode)}</select></label>
 <div id="sourceBox"><label>目标公网 IP（选填）<input id="sourceIP" placeholder="不填时按所选运营商推荐" value="${esc(p.SourceIP)}"></label>
 <small>填写后会向归属地服务查询 IP。公开推荐按运营商匹配，不代表用户当地实测。</small></div>
 <div class="fields"><label>最长延迟 ms<input id="delay" required type="number" min="0" max="10000" step="any" value="${p.MaxDelay}"></label><label>失败率上限 %<input id="loss" required type="number" min="0" max="100" step="any" value="${+(p.MaxLoss*100).toFixed(10)}"></label><label>最低 MB/s<input id="speed" required type="number" min="0" max="10000" step="any" value="${p.MinSpeed}"></label></div>
 <label>定时更新间隔（小时，0 关闭）<input id="hours" type="number" min="0" max="720" required value="${p.Hours}"></label>
 <p>仅生效方案会定时测速并更新。每个 IP 最多下载 1 MiB，检查原域名 TLS。合格地址不足时保留上次结果。</p>
 <div class="flex"><button type="button" class="primary" id="startPool" onclick="poolAction('run')"></button><button type="button" id="stopPool" onclick="poolAction('cancel')">停止</button></div>
 </section></div>
 <section><h2>订阅预览</h2><div id="poolPreview" class="flex"></div><p>应用后，所有已开通 CDN 权限的用户更新订阅即可生效。保留原有 Host、SNI、路径和设备凭据。</p>
 <div class="flex"><button class="primary" type="submit">保存并应用</button><button id="savePool" type="button" onclick="poolAction('save')">仅保存方案</button>
 <button id="deletePool" class="push" type="button" onclick="poolAction('delete')">删除方案</button></div></section></form>
 <section id="jobBox"></section>`
 $('poolForm').oninput=event=>{
  poolPreview()
  if(event.target.id==='poolName'&&results)showJob(results)
 }
 poolSummary()
 poolPreview()
 if(results)showJob(results)
}
function poolPreview(){
 const p=poolFields(),list=[...new Set([...p.PinnedIPs,...p.IPs])]
 $('ipNum').textContent='共 '+list.length+' 个'
 $('sourceBox').hidden=p.RecommendationMode==='manual'
 $('startPool').textContent=p.RecommendationMode==='manual'?'开始 NAS 测速':'获取推荐'
 $('poolPreview').innerHTML='<code>保留原始域名</code>'+list.slice(0,Math.max(0,Math.min(50,p.Count))).map((ip,i)=>`<code>CDN ${i+1} · ${esc(ip)}</code>`).join('')+(list.length<p.Count?'<span class="warn">还缺 '+(p.Count-list.length)+' 个 IP</span>':'')
}
function normalizeIPs(){
 $('poolIPs').value=splitIPs($('poolIPs').value).join('\n')
 $('pins').value=splitIPs($('pins').value).join('\n')
 poolPreview()
}
async function readIPs(input){
 const seq=generation
 const f=input.files[0];if(!f)return
 if(f.size>65536)return note('文件过大，请导入 64 KB 以内的文本')
 let data
 try{data=await f.text()}catch{if(seq===generation&&$('poolRoot'))note('文件读取失败，请重试');return}
 if(seq!==generation||!$('poolRoot'))return
 $('poolIPs').value+='\n'+data;normalizeIPs();input.value=''
}
async function poolAction(action){
 let seq=generation
 try{
  if(!['cancel','delete'].includes(action)&&!$('poolForm').reportValidity())return
  if(action==='delete'&&!confirm('确定删除方案 '+original+'？'))return
  const p=poolFields()
  if(poolConflict&&['save','apply'].includes(action)&&!confirm('方案在编辑期间发生变更。确认使用当前表单的内容保存？'))return
  if(action==='apply'&&!confirm('将 '+p.Name+' 应用到所有开通 CDN 的用户，每个地区下发 '+p.Count+' 条 CDN，确认应用？'))return
  seq=++generation
  clearTimeout(pollCDN)
  const data=await poolRequest(action,['cancel','delete'].includes(action)?undefined:p)
  if(seq!==generation||!$('poolRoot'))return
  if(!data){if(results)showJob(results);return}
  if(action==='delete'){
   store=data.Store
   editPool(store.Profiles.findIndex(x=>x.Name===store.Active))
   note('已删除')
  }else if(action==='apply'||action==='save'){
   const edited=JSON.stringify(poolFields())!==JSON.stringify(p)
   syncPools(data.Store,p)
   note(edited?'已保存提交时的内容，后续修改尚未保存':action==='apply'?'已应用，请更新订阅':'方案已保存')
  }else syncPools(data.Store)
  showJob(data.Job)
 }catch(e){if(seq===generation&&$('poolRoot')){if(results)showJob(results);note(e.message)}}
}
function showJob(j){
 results=j;clearTimeout(pollCDN)
 if(!$('jobBox'))return
 $('startPool').disabled=j.Running
 $('stopPool').disabled=!j.Running
 const other=j.Name&&j.Name!==$('poolName').value.trim()
 const rows=other?[]:j.Results||[],n=other?{}:j.Network||{}
 $('jobBox').innerHTML=`<h2>优选结果　${esc(j.Name)}</h2><p>${other?'当前表单未载入该方案的结果。 ':''}${esc(j.Message||'获取推荐或开始测速后，在这里勾选要使用的 IP。')}</p>
 <small>${esc(n.location)} ${esc(isp[n.carrier]||'')} ${esc(n.warning)} ${(n.sources||[]).map(s=>esc(s.name)+' '+(s.cached?'缓存 ':s.error?'不可用 ':'')+s.count).join(' · ')}</small>
 ${rows.length?`<div style="overflow:auto"><table><thead><tr><th><input type="checkbox" onchange="document.querySelectorAll('.pickIP').forEach(x=>x.checked=this.checked)"></th><th>地址</th><th>延迟</th><th>失败率</th><th>MB/s</th><th>依据</th></tr></thead><tbody>${rows.map((r,i)=>`<tr><td><input type="checkbox" class="pickIP" value="${esc(r.ip)}" ${r.tlsOK||r.recommendation&&!r.delay&&!r.loss?'checked':''}></td><td>${esc(r.ip)}</td><td>${r.delay?r.delay.toFixed(0)+' ms':'—'}</td><td>${r.loss||r.delay?Math.round(r.loss*100)+'%':'—'}</td><td>${r.speed?r.speed.toFixed(2):'—'}</td><td>${esc(r.basis)} ${esc((r.sources||[]).join(' / '))}</td></tr>`).join('')}</tbody></table></div>
 <div class="flex"><button onclick="takeIPs('replace')">替换候选列表</button><button onclick="takeIPs('add')">追加所选</button><button onclick="takeIPs('pin')">保留所选</button><button onclick="takeIPs('copy')">复制所选</button></div>`:''}`
 const active=store.Profiles.find(x=>x.Name===store.Active)
 if(j.Running||active.Count&&active.Hours){
  const seq=generation
  const current=()=>seq===generation&&$('poolRoot')
  schedule()
  async function poll(){
   if(!current())return
   try{
    const data=await poolRequest('state')
    if(!current())return
    if(!data){schedule();return}
    syncPools(data.Store)
    if(JSON.stringify(data.Job)===JSON.stringify(j))schedule()
    else showJob(data.Job)
   }catch(e){if(current()){note(e.message);schedule()}}
  }
  function schedule(){
   const active=store.Profiles.find(x=>x.Name===store.Active)
   if(j.Running||active.Count&&active.Hours)pollCDN=setTimeout(poll,j.Running?2000:60000)
  }
 }
}
function takeIPs(mode){
 const ips=[...document.querySelectorAll('.pickIP:checked')].map(x=>x.value)
 if(!ips.length)return note('请先勾选 IP')
 if(mode==='copy')return copy(ips.join('\n'))
 const f=$(mode==='pin'?'pins':'poolIPs')
 f.value=(mode==='replace'?'':f.value+'\n')+ips.join('\n')
 normalizeIPs();note('已填入，检查预览后保存并应用')
}
