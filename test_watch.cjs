const vm = require('node:vm');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const nodes = {}, storage = new Map();
const document = {
  getElementById: id => nodes[id] ??= {replaceChildren(){}},
  createElement: () => ({append(){}}),
  addEventListener(){}
};
const localStorage = {
  getItem:k => storage.get(k), setItem:(k,v)=>storage.set(k,v), removeItem:k=>storage.delete(k)
};
const routes = [];
let devices = [{id:'a',agent:'Firefox',created:1,seen:1}];
let failPulses = false, assigned = null, replaced = null, scheduled = null;
const fetch = async (path, options) => {
  if (!path.startsWith('/api/')) return {};  // The gateway request made by portalLogout.
  routes.push(path);
  if (path !== '/api/signin') assert.equal(options.headers.Authorization,'Bearer abc');
  if (failPulses && path === '/api/pulse') throw new Error('down');
  return {ok:true,json:async()=>({
    '/api/signin':{token:'abc'}, '/api/signout':{},
    '/api/pulse':{name:'alice',current:'a',devices},
    '/api/ack':{accepted:true,url:'http://10.1.2.1:1000/logout?logout'}
  })[path]};
};
vm.runInNewContext(fs.readFileSync(__dirname+'/app.js','utf8'),{
  document,localStorage,fetch,AbortSignal,clearTimeout,
  window:{addEventListener(){}, open(){}},
  location:{assign(url){assigned=url}, replace(url){replaced=url}},
  setTimeout(fn){scheduled=fn; return 1;}
});
const signIn = async () => {
  document.getElementById('username').value = 'alice';
  document.getElementById('password').value = 'secret';
  await nodes.login.onsubmit({preventDefault(){}});
  await new Promise(resolve=>setImmediate(resolve));
};
(async()=>{
  assert.equal(nodes.dashboard.hidden,true);
  await signIn();
  assert.equal(nodes.password.value,'');
  assert.equal(nodes.dashboard.hidden,false);
  assert.equal(nodes.who.textContent,'alice · My devices');
  await nodes.signout.onclick();
  assert.equal(nodes.login.hidden,false);
  assert.equal(storage.size,0);
  assert.deepEqual(routes,['/api/signin','/api/pulse','/api/signout']);

  // Remote logout: a queued request is acknowledged, the session cleared, and the gateway URL opened.
  await signIn();
  devices = [{id:'a',agent:'Firefox',created:1,seen:1,requested:5}];
  await scheduled();
  assert.equal(replaced,'http://10.1.2.1:1000/logout?logout');
  assert.equal(storage.size,0);
  assert.ok(routes.includes('/api/ack'));

  // Inverse watchdog: three failed pulses in a row log the device out of the gateway.
  devices = [{id:'a',agent:'Firefox',created:1,seen:1}];
  failPulses = true;
  await scheduled();
  await scheduled();
  assert.equal(assigned,null);
  await scheduled();
  assert.equal(assigned,'http://192.168.40.1:1000/logout?logout');
  assert.equal(nodes.login.hidden,false);
  console.log('Dashboard simulation passed');
})();
