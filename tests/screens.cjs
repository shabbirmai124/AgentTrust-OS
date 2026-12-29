// Run against a fresh synthetic demo only. No credential screenshots.
const {chromium}=require("playwright");
const assert=require("node:assert/strict");

(async()=>{
 const b=await chromium.launch({executablePath:process.env.CHROME,headless:true});
 try {
 const p=await b.newPage({viewport:{width:1440,height:960},timezoneId:"Asia/Dhaka"});
 const errors=[];
 p.on("pageerror",e=>errors.push(e.message));
 p.setDefaultTimeout(5000);
 const act=id=>p.locator('[data-do="'+id+'"]').first().click();
 const shot=async id=>{
   await p.screenshot({path:"docs/screens/"+id+".png"});
   console.log(id,await p.title());
 };
 await p.goto(process.env.AT_URL||"http://127.0.0.1:8741/");
 await p.getByText("Synthetic demo",{exact:true}).waitFor();
 await shot("01-overview");
 await act("go:Agents");await shot("02-agents");
 await act("register");await shot("03-registration");await act("close");
 await act("go:Policies");await shot("04-policies");
 await act("policy:ticket.create");await shot("05-policy-editor");await act("close");
 await act("go:Approvals");await shot("06-approvals");
 await p.locator('[data-do^="review:"]').first().click();
 await shot("07-review");await act("close");
 await act("go:Audit trail");await act("verify");await p.getByText("Ledger verified").waitFor();await act("close");await p.selectOption("#filter","deny");await shot("08-audit");
 await p.locator('tr').filter({hasText:"call"}).first().getByRole("button").click();
 await p.locator('[data-do^="replay:"]').click();
 await p.locator("#comparison .tag").waitFor();await shot("09-replay");await act("close");
 await act("go:Simulator");await p.selectOption("#tool","report.export");await act("simulate");
 await p.locator("#result .tag").waitFor();await shot("10-simulator");
 assert.equal(await p.locator("#result .tag").innerText(),"Blocked");
 await act("go:Approvals");const count=await p.locator("tbody tr").count();
 await p.locator('[data-do^="review:"]').first().click();
 await p.locator('[data-do^="approve:"]').click();
 await p.waitForFunction(n=>document.querySelectorAll("tbody tr").length===n-1,count);
 await act("go:Agents");await act("register");await p.fill("#name","Test Operator Agent");
 await p.locator("[name=scope]").first().check();await act("issue");
 await p.getByText("Credential issued").waitFor();await act("close");
 await p.getByText("Test Operator Agent",{exact:true}).waitFor();
 await act("go:Overview");await p.locator('[data-do^="trace:"]').first().click();await p.locator("#query").waitFor();await act("go:Overview");await p.setViewportSize({width:390,height:844});
 assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
 assert.deepEqual(errors,[]);console.log("Browser checks passed");
 } finally {await b.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
