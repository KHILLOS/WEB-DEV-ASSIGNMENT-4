const {test}=require('node:test');
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {randomBytes}=require('node:crypto');
const {once}=require('node:events');
const {setTimeout:delay}=require('node:timers/promises');

test('Authentication, RBAC, isolated notes CRUD and authenticated room chat', {timeout:45000}, async t=>{
 const child=spawn(process.execPath,['server.js'],{env:{...process.env,PORT:'0',DB_PATH:':memory:',JWT_SECRET:randomBytes(48).toString('hex'),ADMIN_EMAIL:'admin@example.test',ADMIN_PASSWORD:'AdminTest123!'},stdio:['ignore','pipe','pipe']});
 t.after(()=>child.kill());let output='';child.stdout.on('data',d=>output+=d);child.stderr.on('data',d=>output+=d);
 for(let i=0;i<100&&!output.includes('[server] listening');i++)await delay(100);
 const base=output.match(/http:\/\/localhost:\d+/)?.[0];assert.ok(base,output);
 async function api(method,path,body,token){const headers={};if(body!==undefined)headers['Content-Type']='application/json';if(token)headers.Authorization=`Bearer ${token}`;const r=await fetch(base+path,{method,headers,body:body===undefined?undefined:JSON.stringify(body)});return {status:r.status,body:await r.json()};}
 const signup=(username,email)=>api('POST','/api/auth/signup',{username,email,password:'Demo123456',role:'admin'});
 const a=await signup('Aditi','aditi@example.test');assert.equal(a.status,201);assert.equal(a.body.role,'user');assert.ok(!('password_hash' in a.body));assert.equal((await signup('Aditi','aditi@example.test')).status,409);
 assert.equal((await signup('Rohan','rohan@example.test')).status,201);
 const login=async(email,password='Demo123456')=>(await api('POST','/api/auth/login',{email,password})).body.token;
 const ta=await login('aditi@example.test'),tb=await login('rohan@example.test'),admin=await login('admin@example.test','AdminTest123!');assert.ok(ta&&tb&&admin);
 assert.equal((await api('POST','/api/auth/login',{email:'aditi@example.test',password:'wrongpassword'})).status,401);
 assert.equal((await api('GET','/api/notes')).status,403);assert.equal((await api('GET','/api/notes',undefined,'bad-token')).status,401);
 assert.equal((await api('GET','/api/profile',undefined,ta)).body.username,'Aditi');assert.equal((await api('GET','/api/admin/users',undefined,ta)).status,403);assert.equal((await api('GET','/api/admin/users',undefined,admin)).body.length,3);
 const created=await api('POST','/api/notes',{title:'First note',content:'Lab 4'},ta);assert.equal(created.status,201);const id=created.body._id;
 assert.equal((await api('GET','/api/notes',undefined,ta)).body.length,1);assert.equal((await api('GET','/api/notes',undefined,tb)).body.length,0);assert.equal((await api('GET',`/api/notes/${id}`,undefined,tb)).status,404);assert.equal((await api('PUT',`/api/notes/${id}`,{title:'bad',content:'bad'},tb)).status,404);assert.equal((await api('DELETE',`/api/notes/${id}`,undefined,tb)).status,404);
 assert.equal((await api('PUT',`/api/notes/${id}`,{title:'Updated',content:'Done'},ta)).body.title,'Updated');assert.equal((await api('DELETE',`/api/notes/${id}`,undefined,ta)).status,200);assert.equal((await api('GET','/api/notes',undefined,ta)).body.length,0);
 // Exercise the actual Socket.IO protocol using Node's built-in WebSocket client.
 function peer(token){const ws=new WebSocket(base.replace('http:','ws:')+'/socket.io/?EIO=4&transport=websocket');t.after(()=>ws.close());const packets=[];ws.addEventListener('message',e=>{const p=String(e.data);packets.push(p);if(p.startsWith('0'))ws.send('40'+JSON.stringify({token}));if(p==='2')ws.send('3');});return {ws,packets,wait:async prefix=>{for(let i=0;i<100;i++){const p=packets.find(p=>p.startsWith(prefix));if(p)return p;await delay(30);}throw Error('Missing packet '+prefix+': '+packets.join(';'));}};}
 const bad=peer('invalid');await bad.wait('44');const p1=peer(ta),p2=peer(tb);await Promise.all([p1.wait('40'),p2.wait('40')]);p1.ws.send('421["joinRoom","general"]');p2.ws.send('421["joinRoom","general"]');await Promise.all([p1.wait('431'),p2.wait('431')]);p1.ws.send('422["chatMessage","Hello from Aditi"]');const packet=await p2.wait('42["chatMessage"');assert.ok(packet.includes('Hello from Aditi'));assert.ok(packet.includes('Aditi'));await p1.wait('432');assert.ok(output.includes('note:created')&&output.includes('chat:message'));
});
