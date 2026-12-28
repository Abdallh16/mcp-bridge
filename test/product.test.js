'use strict';
const assert=require('node:assert/strict'); const http=require('node:http'); const crypto=require('node:crypto'); const test=require('node:test');
const {createGateway,configFromEnv}=require('../src/server');
const listen=s=>new Promise(r=>s.listen(0,'127.0.0.1',()=>r(s.address().port)));
const close=s=>new Promise(r=>s.close(r));
async function post(port,path,body,headers={}){const res=await fetch(`http://127.0.0.1:${port}${path}`,{method:'POST',headers:{'content-type':'application/json',...headers},body:JSON.stringify(body)});const text=await res.text();return{status:res.status,headers:res.headers,body:text?JSON.parse(text):null};}
const rpc=(port,method,params={},headers={},id=1)=>post(port,'/mcp',{jsonrpc:'2.0',id,method,params},headers);
function upstream(name,tools){const seen=[];const server=http.createServer(async(req,res)=>{const chunks=[];for await(const c of req)chunks.push(c);const p=JSON.parse(Buffer.concat(chunks).toString()||'{}');seen.push(p);
 if(p.method==='notifications/initialized'){res.writeHead(202);return res.end();}
 let result;
 if(p.method==='initialize')result={protocolVersion:p.params.protocolVersion,capabilities:{tools:{},resources:{},prompts:{}},serverInfo:{name,version:'1'}};
 else if(p.method==='tools/list')result={tools};
 else if(p.method==='tools/call')result={content:[{type:'text',text:`${name}:${p.params.name}:${JSON.stringify(p.params.arguments)}`}],isError:false};
 else if(p.method==='resources/list')result={resources:[{uri:`file://${name}/readme`,name:`${name} readme`,description:'Project readme',mimeType:'text/plain'}]};
 else if(p.method==='resources/read')result={contents:[{uri:p.params.uri,mimeType:'text/plain',text:`hello from ${name}`}]};
 else if(p.method==='prompts/list')result={prompts:[{name:'summarize',description:'Summarize text',arguments:[{name:'text',required:true}]}]};
 else if(p.method==='prompts/get')result={messages:[{role:'user',content:{type:'text',text:`Summarize ${p.params.arguments.text}`}}]};
 else {res.writeHead(400,{'content-type':'application/json'});return res.end(JSON.stringify({jsonrpc:'2.0',id:p.id,error:{code:-32601,message:'no'}}));}
 res.writeHead(200,{'content-type':'application/json','mcp-session-id':`${name}-session`});res.end(JSON.stringify({jsonrpc:'2.0',id:p.id,result}));});
 return{server,seen};}
const alice='alice-token-12345678901234567890'; const bob='bob-token-1234567890123456789012';
test('standard MCP multi-server gateway: lazy discovery, policies, isolation, resources/prompts, cache, audit',async()=>{
 const docs=upstream('docs',[{name:'search_docs',description:'Search documentation',inputSchema:{type:'object',properties:{q:{type:'string'}}},annotations:{readOnlyHint:true}},{name:'delete_doc',description:'Delete documentation',inputSchema:{type:'object'},annotations:{readOnlyHint:false,destructiveHint:true}}]);
 const crm=upstream('crm',[{name:'find_customer',description:'Find customer records',inputSchema:{type:'object'},annotations:{readOnlyHint:true}}]);
 const dp=await listen(docs.server), cp=await listen(crm.server); const audit=[];
 const gw=createGateway({allowPrivateEndpoints:true,catalogTtlMs:500,auditLog:e=>audit.push(e),
  users:[{id:'alice',token:alice,policy:{writePolicy:'confirm',readTools:['docs:search_docs','crm:find_customer']}},{id:'bob',token:bob,policy:{readOnly:true,allowServers:['docs']}}],
  servers:[{id:'docs',name:'Docs',endpoint:`http://127.0.0.1:${dp}/mcp`},{id:'crm',name:'CRM',endpoint:`http://127.0.0.1:${cp}/mcp`}]});
 const port=await listen(gw.server);
 try{
  const init=await rpc(port,'initialize',{protocolVersion:'2025-03-26',capabilities:{},clientInfo:{name:'test',version:'1'}},{authorization:`Bearer ${alice}`});
  assert.equal(init.body.result.protocolVersion,'2025-03-26'); const sid=init.headers.get('mcp-session-id'); assert.ok(sid.length>=32);
  const h={authorization:`Bearer ${alice}`,'mcp-session-id':sid,'mcp-protocol-version':'2025-03-26'};
  assert.equal((await post(port,'/mcp',{jsonrpc:'2.0',method:'notifications/initialized',params:{}},h)).status,202);
  const listed=await rpc(port,'tools/list',{},h); assert.deepEqual(listed.body.result.tools.map(t=>t.name),['list_servers','search_tools','describe_tool','call_tool','list_resources','read_resource','list_prompts','get_prompt','manage_server','add_dynamic_server']);
  const call=async(name,args,headers=h)=>(await rpc(port,'tools/call',{name,arguments:args},headers)).body.result;
  assert.equal((await call('list_servers',{})).structuredContent.servers.length,2);
  const search=await call('search_tools',{query:'documentation search'}); assert.equal(search.structuredContent.results[0].name,'search_docs');
  assert.equal((await call('describe_tool',{server_id:'docs',tool_name:'search_docs'})).structuredContent.tool.inputSchema.properties.q.type,'string');
  assert.match((await call('call_tool',{server_id:'docs',tool_name:'search_docs',arguments:{q:'x'}})).content[0].text,/docs:search_docs/);
  const blocked=await call('call_tool',{server_id:'docs',tool_name:'delete_doc',arguments:{}}); assert.equal(blocked.isError,true); assert.equal(blocked.structuredContent.error_type,'POLICY_DENIED'); // legacy writes restricted; confirm_write is a no-op
  assert.equal((await call('call_tool',{server_id:'docs',tool_name:'delete_doc',arguments:{},confirm_write:true})).structuredContent.error_type,'POLICY_DENIED');
  assert.equal((await call('list_resources',{query:'readme'})).structuredContent.results.length,2);
  assert.match(JSON.stringify(await call('read_resource',{server_id:'crm',uri:'file://crm/readme'})),/hello from crm/);
  assert.equal((await call('list_prompts',{})).structuredContent.results.length,2);
  assert.match(JSON.stringify(await call('get_prompt',{server_id:'docs',name:'summarize',arguments:{text:'hi'}})),/Summarize hi/);
  const before=docs.seen.filter(p=>p.method==='tools/list').length;
  await call('search_tools',{query:'docs'}); assert.equal(docs.seen.filter(p=>p.method==='tools/list').length,before);
  await new Promise(r=>setTimeout(r,550)); await call('search_tools',{query:'docs'});
  assert.ok(docs.seen.filter(p=>p.method==='tools/list').length>before);
  const bh={authorization:`Bearer ${bob}`};
  const bobServers=await rpc(port,'tools/call',{name:'list_servers',arguments:{}},bh);
  assert.equal(bobServers.body.result.structuredContent.servers.find(s=>s.id==='crm').allowed,false);
  const bobSearch=await rpc(port,'tools/call',{name:'search_tools',arguments:{query:'customer'}},bh);
  assert.equal(bobSearch.body.result.structuredContent.results.length,0);
  const bobWrite=await rpc(port,'tools/call',{name:'call_tool',arguments:{server_id:'docs',tool_name:'delete_doc',arguments:{},confirm_write:true}},bh);
  assert.equal(bobWrite.body.result.structuredContent.error_type,'POLICY_DENIED');
  const stolen=await rpc(port,'ping',{},{authorization:`Bearer ${bob}`,'mcp-session-id':sid}); assert.equal(stolen.status,404);
  const del=await fetch(`http://127.0.0.1:${port}/mcp`,{method:'DELETE',headers:h}); assert.equal(del.status,204);
  assert.ok(audit.some(e=>e.principal==='alice'&&e.server==='docs'&&e.tool==='search_docs'&&e.outcome==='ok'));
  assert.equal(JSON.stringify(audit).includes(alice),false);
 }finally{await close(gw.server);await close(docs.server);await close(crm.server);}
});
test('dynamic servers are opt-in and isolated per user',async()=>{
 const up=upstream('dyn',[{name:'ping_tool',description:'Ping',inputSchema:{type:'object'},annotations:{readOnlyHint:true}}]); const upPort=await listen(up.server);
 const gw=createGateway({allowPrivateEndpoints:true,users:[{id:'alice',token:alice,policy:{allowDynamicServers:true}},{id:'bob',token:bob,policy:{}}],servers:[]});
 const port=await listen(gw.server);
 try{
  const added=await rpc(port,'tools/call',{name:'add_dynamic_server',arguments:{id:'dyn',endpoint:`http://127.0.0.1:${upPort}/mcp`}},{authorization:`Bearer ${alice}`});
  assert.equal(added.body.result.structuredContent.server.connected,true);
  const bobList=await rpc(port,'tools/call',{name:'list_servers',arguments:{}},{authorization:`Bearer ${bob}`});
  assert.equal(bobList.body.result.structuredContent.servers.length,0);
  const bobAdd=await rpc(port,'tools/call',{name:'add_dynamic_server',arguments:{id:'x',endpoint:`http://127.0.0.1:${upPort}/mcp`}},{authorization:`Bearer ${bob}`});
  assert.equal(bobAdd.body.result.structuredContent.error_type,'POLICY_DENIED');
 }finally{await close(gw.server);await close(up.server);}
});
test('OAuth client credentials, refresh and authorization-code PKCE without secret leakage',async()=>{
 const tokenCalls=[]; let challenge=null;
 const oauthServer=http.createServer(async(req,res)=>{const chunks=[];for await(const c of req)chunks.push(c);const form=new URLSearchParams(Buffer.concat(chunks).toString());tokenCalls.push({form:Object.fromEntries(form),auth:req.headers.authorization});
  if(form.get('grant_type')==='authorization_code'){const verifier=form.get('code_verifier');assert.equal(crypto.createHash('sha256').update(verifier).digest('base64url'),challenge);}
  res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({access_token:`access-${tokenCalls.length}`,expires_in:3600,refresh_token:'refresh-secret'}));});
 const oauthPort=await listen(oauthServer);
 const up=upstream('secure',[{name:'read_it',description:'Read',inputSchema:{type:'object'},annotations:{readOnlyHint:true}}]); const upPort=await listen(up.server);
 const gw=createGateway({allowPrivateEndpoints:true,users:[{id:'alice',token:alice,policy:{}}],servers:[
  {id:'cc',endpoint:`http://127.0.0.1:${upPort}/mcp`,oauth:{tokenEndpoint:`http://127.0.0.1:${oauthPort}/token`,clientId:'client',clientSecret:'client-secret',grantType:'client_credentials'}},
  {id:'pkce',endpoint:`http://127.0.0.1:${upPort}/mcp`,oauth:{authorizationEndpoint:`http://127.0.0.1:${oauthPort}/authorize`,tokenEndpoint:`http://127.0.0.1:${oauthPort}/token`,clientId:'client',redirectUri:'http://127.0.0.1/callback',scopes:['mcp']}}
 ]});
 const port=await listen(gw.server); const h={authorization:`Bearer ${alice}`};
 try{
  const search=await rpc(port,'tools/call',{name:'search_tools',arguments:{server_id:'cc',query:'read'}},h);
  assert.equal(search.body.result.structuredContent.results[0].name,'read_it'); assert.equal(tokenCalls[0].form.grant_type,'client_credentials');
  const started=await post(port,'/oauth/start',{server_id:'pkce'},h); const url=new URL(started.body.authorization_url);
  challenge=url.searchParams.get('code_challenge'); assert.equal(url.searchParams.get('code_challenge_method'),'S256');
  const done=await post(port,'/oauth/callback',{server_id:'pkce',code:'code-1',state:url.searchParams.get('state')},h);
  assert.equal(done.body.authorized,true); assert.equal(JSON.stringify(done.body).includes('refresh-secret'),false);
 }finally{await close(gw.server);await close(up.server);await close(oauthServer);}
});
test('config file shape resolves secrets from environment references',()=>{
 const cfg=configFromEnv({NODE_ENV:'production',MCP_BRIDGE_CONFIG_JSON:JSON.stringify({users:[{id:'alice',token:alice}],servers:[{id:'docs',endpoint:'https://example.com/mcp',headersEnv:{authorization:'DOCS_AUTH'}}]}),DOCS_AUTH:'Bearer remote-secret'});
 assert.equal(cfg.users[0].id,'alice'); assert.equal(cfg.servers[0].headers.authorization,'Bearer remote-secret');
 assert.throws(()=>configFromEnv({MCP_BRIDGE_CONFIG_JSON:'{"servers":[{"id":"x","endpoint":"https://e.com/mcp","headersEnv":{"authorization":"MISSING"}}]}'}),/missing environment secret/);
});
