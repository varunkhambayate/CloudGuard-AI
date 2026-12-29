/* Exercise the actual browser JS in a minimal DOM harness, without a network or
   browser binary. This verifies logic, not visual layout. */
const assert=require("node:assert/strict");
const fs=require("node:fs");
const path=require("node:path");
const vm=require("node:vm");
const root=path.resolve(__dirname,"..");
const html=fs.readFileSync(path.join(root,"docs/index.html"),"utf8");
const ids=[...html.matchAll(/\bid="([^"]+)"/g)].map(m=>m[1]);
class Element {
  constructor(tag="div"){this.tagName=tag;this.children=[];this.handlers={};this.hidden=false;this.value="";this.textContent="";this.className="";this.attributes={};}
  append(...children){this.children.push(...children)}
  replaceChildren(...children){this.children=[...children]}
  addEventListener(event,handler){this.handlers[event]=handler}
  setAttribute(name,value){this.attributes[name]=value}
  scrollIntoView(){}
}
const elements=Object.fromEntries(ids.map(id=>[id,new Element()]));
let network=0;
const context=vm.createContext({
  window:{}, document:{body:{dataset:{mode:"demo"}},getElementById:id=>elements[id]||null,createElement:tag=>new Element(tag)},
  fetch:()=>{network++;throw Error("Demo must not make API requests.");}, console,
});
vm.runInContext(fs.readFileSync(path.join(root,"docs/assets/reports.js"),"utf8"),context);
vm.runInContext(fs.readFileSync(path.join(root,"docs/assets/app.js"),"utf8"),context);
const drain=()=>new Promise(resolve=>setImmediate(resolve));
(async()=>{
  await drain();
  assert.equal(elements.target.textContent,"OpsPilot");
  assert.equal(elements.decision.textContent,"BLOCK · HIGH");
  assert.equal(elements.findings.children.length,2);
  assert.equal(elements.history.children.length,3);
  assert.equal(elements.count.textContent,"2 matching findings");
  elements.findings.children[0].children[1].children[0].handlers.click();
  assert.match(elements["detail-title"].textContent,/KSV-0014/);
  assert.match(elements.ai.textContent,/AI was not run/);
  assert.equal(elements["ai-command"].hidden,true);
  elements.history.children[1].handlers.click();
  await drain();
  assert.equal(elements.target.textContent,"python:3.12-slim");
  assert.equal(elements.count.textContent,"241 matching findings");
  elements.severity.value="HIGH";
  elements.severity.handlers.input();
  assert.equal(elements.count.textContent,"53 matching findings");
  elements.next.handlers.click();
  assert.equal(elements.page.textContent,"2 / 2");
  elements.search.value="no-such-item";
  elements.search.handlers.input();
  assert.equal(elements.count.textContent,"0 matching findings");
  elements.history.children[2].handlers.click();
  await drain();
  assert.equal(elements.target.textContent,"CloudGuard-AI");
  assert.equal(elements.decision.textContent,"PASS · HIGH");
  assert.equal(elements.search.value,"");
  assert.equal(elements.severity.value,"");
  assert.equal(elements.count.textContent,"0 matching findings");
  assert.equal(network,0);
  assert.equal(elements.file,undefined);
  console.log("PASS: real report selection, filtering, pagination, detail, no remote API or upload.");
})().catch(err=>{console.error(err);process.exitCode=1;});
