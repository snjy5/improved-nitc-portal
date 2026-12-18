const vm = require('node:vm');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const nodes = {}, storage = new Map();
const document = {
  getElementById: id => nodes[id] ??= {replaceChildren(){}},
  createElement: () => ({append(){}})
};
const localStorage = {
  getItem:k => storage.get(k), setItem:(k,v)=>storage.set(k,v), removeItem:k=>storage.delete(k)
};
const routes = [];
const fetch = async (path, options) => {
  routes.push(path);
  if (path !== '/api/signin') assert.equal(options.headers.Authorization,'Bearer abc');
  return {ok:true,json:async()=>({
    '/api/signin':{token:'abc'}, '/api/signout':{},
    '/api/pulse':{name:'alice',current:'a',devices:[{id:'a',agent:'Firefox',created:1,seen:1}]}
  })[path]};
};
vm.runInNewContext(fs.readFileSync(__dirname+'/app.js','utf8'),{
  document,localStorage,fetch,AbortSignal,window:{addEventListener(){}},clearTimeout,setTimeout(){}
});
(async()=>{
  assert.equal(nodes.dashboard.hidden,true);
  document.getElementById('username').value = 'alice';
  document.getElementById('password').value = 'secret';
  await nodes.login.onsubmit({preventDefault(){}});
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(nodes.password.value,'');
  assert.equal(nodes.dashboard.hidden,false);
  assert.equal(nodes.who.textContent,'alice · My devices');
  await nodes.signout.onclick();
  assert.equal(nodes.login.hidden,false);
  assert.equal(storage.size,0);
  assert.deepEqual(routes,['/api/signin','/api/pulse','/api/signout']);
  console.log('Dashboard simulation passed');
})();
