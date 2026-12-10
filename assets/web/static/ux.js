(() => {
 const make=(tag,cls,text)=>{const e=document.createElement(tag);e.className=cls||'';if(text)e.textContent=text;return e};
 const overview=document.querySelector('#overview');
 const summary=overview.querySelector('.summary');
 const details=make('details','overview-details');details.append(make('summary','','服务、DNS 与系统详情'));overview.querySelector('.grid').before(details);details.append(overview.querySelector('.grid'));
 const context=make('div','panel overview-context');context.innerHTML='<div><span class="note">当前代理选择</span><strong id="overviewNode">正在读取…</strong></div><div><span class="note">订阅更新</span><strong id="overviewSubscriptions">正在读取…</strong></div><button class="btn" id="overviewOpenProxy">管理节点与订阅</button>';summary.after(context);
 document.querySelector('#overviewOpenProxy').onclick=()=>switchView('proxies');
 const oldRender=render;render=function(d){oldRender(d);document.querySelectorAll('#tproxy [data-counter]').forEach(e=>{e.textContent=fmt(d.tproxy[e.dataset.counter])});};
 let overviewBusy=false;
 async function overviewContext(){if(overviewBusy||document.querySelector('#app').classList.contains('hidden'))return;overviewBusy=true;try{const [g,s]=await Promise.all([api('/api/mihomo/groups'),api('/api/mihomo/subscriptions')]);const groups=g.groups||g;const values=Array.isArray(groups)?groups:Object.values(groups);const group=values.find(x=>x&&x.name==='代理节点');document.querySelector('#overviewNode').textContent=group?.current||group?.now||'请在节点页查看';const es=s.subscriptions||[],bad=es.filter(x=>x.enabled&&x.last_error);const target=document.querySelector('#overviewSubscriptions');target.textContent=bad.length?`${bad.length} 个订阅更新异常`:`${es.length} 个订阅 · 无已记录错误`;target.classList.toggle('bad',bad.length>0);}catch(e){document.querySelector('#overviewSubscriptions').textContent='暂时无法读取';}finally{overviewBusy=false;}}
 const originalRefresh=refresh;refresh=async function(){await originalRefresh();await overviewContext()};
 const proxies=document.querySelector('#proxies'),work=proxies.querySelector('.proxy-workbench'),board=work.querySelector('.strategy-board'),panels=[...board.children].filter(e=>e.classList.contains('connections-panel'));
 const tabs=make('nav','proxy-tabs');tabs.setAttribute('aria-label','代理管理分类');proxies.prepend(tabs);
 const nodes=make('div','proxy-pane');nodes.id='proxy-pane-nodes';work.before(nodes);nodes.append(work);
 const rules=make('div','proxy-pane hidden');rules.id='proxy-pane-rules';rules.append(panels[0]);
 const connections=make('div','proxy-pane hidden');connections.id='proxy-pane-connections';connections.append(panels[1]);
 const subs=make('div','proxy-pane hidden');subs.id='proxy-pane-subscriptions';
 const modal=document.querySelector('#subscriptionModal'),content=modal.firstElementChild;content.classList.remove('loginbox','modal-wide');content.classList.add('subscription-page');subs.append(content);modal.remove();content.querySelector('#subscriptionCancel').hidden=true;
 proxies.append(subs,rules,connections);
 const panes={nodes,subscriptions:subs,rules,connections};
 function select(key){Object.entries(panes).forEach(([k,p])=>p.classList.toggle('hidden',k!==key));tabs.querySelectorAll('button').forEach(b=>{b.classList.toggle('active',b.dataset.pane===key);b.setAttribute('aria-pressed',String(b.dataset.pane===key))});if(key==='subscriptions')loadSubscriptions();if(key==='rules'){loadRules();loadRuleAnalysis()}}
 for(const [key,title] of Object.entries({nodes:'节点',subscriptions:'订阅',rules:'分流规则',connections:'活动连接'})){const b=make('button','btn',title);b.dataset.pane=key;b.onclick=()=>select(key);tabs.append(b)}
 document.querySelector('#changeSubscription').onclick=()=>select('subscriptions');select('nodes');
 // Mobile rows retain their column labels when their headers are hidden.
 let pending=false;function labelTables(){pending=false;document.querySelectorAll('table').forEach(t=>{const labels=[...t.querySelectorAll('thead th')].map(e=>e.textContent);t.querySelectorAll('tbody tr').forEach(tr=>[...tr.children].forEach((td,i)=>{const label=td.colSpan>1?'':labels[i]||'';if(td.dataset.label!==label)td.dataset.label=label}))})}
 new MutationObserver(()=>{if(!pending){pending=true;requestAnimationFrame(labelTables)}}).observe(document.querySelector('#app'),{childList:true,subtree:true});labelTables();
 document.querySelector('#showPassword').onclick=()=>{const p=document.querySelector('#password'),b=document.querySelector('#showPassword');p.type=p.type==='password'?'text':'password';b.textContent=p.type==='password'?'显示':'隐藏';b.setAttribute('aria-pressed',String(p.type==='text'))};
 const login=document.querySelector('#loginForm'),oldLogin=login.onsubmit;login.onsubmit=async e=>{const b=login.querySelector('[type=submit]');b.disabled=true;b.textContent='正在登录…';try{await oldLogin(e)}finally{b.disabled=false;b.textContent='登录'}};
})();
