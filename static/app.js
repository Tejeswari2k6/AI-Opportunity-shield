const $ = id => document.getElementById(id);
const highSample = "Congratulations! You are selected for a work-from-home internship. Earn ₹50,000 per month. Pay ₹999 as a registration fee to confirm your position. No interview required. Limited seats, act now! Contact only on WhatsApp. Apply here https://bit.ly/example";
const lowSample = "We invite applications for a Software Engineering Intern role. Apply through the careers page on our official company website. Shortlisted candidates complete two technical interviews. The paid internship includes documented responsibilities and compensation terms.";
$("sampleHigh").onclick=()=>{$("message").value=highSample;};
$("sampleLow").onclick=()=>{$("message").value=lowSample;};
function esc(s){return String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
$("analyze").onclick=async()=>{
 const text=$("message").value.trim(); if(text.length<20){alert("Paste at least 20 characters.");return;}
 const btn=$("analyze");btn.disabled=true;btn.textContent="Analyzing…";
 try{
  const res=await fetch("/api/analyze",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({text,language:$("language").value})});
  const data=await res.json();if(!res.ok)throw new Error(data.error||"Analysis failed");
  $("results").classList.remove("hidden");$("score").textContent=data.score;$("level").textContent=data.level+" RISK";
  $("verdict").className="verdict "+data.level.toLowerCase();
  $("verdictTitle").textContent=data.level==="HIGH"?"Pause and verify":data.level==="MEDIUM"?"Proceed with caution":"Few warning signs found";
  $("disclaimer").textContent=data.disclaimer;$("explanation").textContent=data.explanation;$("modelTag").textContent=data.language.toUpperCase()+" · "+(data.agent_trace.at(-1)?.details||"ANALYZED");
  $("findingCount").textContent="("+data.findings.length+")";
  $("findings").innerHTML=data.findings.length?data.findings.map(f=>`<article class="finding"><div class="findinghead"><span>${esc(f.label)}</span><span class="points">+${f.points} points</span></div><p>${esc(f.why)}</p><div class="evidence">Evidence: “${esc(f.evidence)}”</div></article>`).join(""):"<p class='evidence'>No configured scam indicators matched. This is not proof of legitimacy.</p>";
  $("urls").innerHTML=data.urls.length?data.urls.map(u=>`<article class="urlitem"><b>${esc(u.host||u.url)}</b> <span class="status">${esc(u.status)} · ${esc(u.risk)}</span>${u.reasons.map(r=>`<p>• ${esc(r)}</p>`).join("")}</article>`).join(""):"<p class='evidence'>No URLs found in the submitted message.</p>";
  $("knowledge").innerHTML=data.knowledge.length?data.knowledge.map(k=>`<article class="knowledgeitem"><b>${esc(k.source)} · relevance ${k.similarity}</b><p>${esc(k.text)}</p></article>`).join(""):"<p class='evidence'>No local knowledge chunks matched strongly. The safety checklist is still available.</p>";
  $("agents").innerHTML=data.agent_trace.map(a=>`<div class="agent"><b>${esc(a.agent)}</b><span>${esc(a.action)}<br>${esc(a.details)}</span></div>`).join("");
  $("checks").innerHTML=data.checklist.map(c=>`<div class="check">${esc(c)}</div>`).join("");
  $("results").scrollIntoView({behavior:"smooth"});
 }catch(e){alert(e.message);}finally{btn.disabled=false;btn.innerHTML='Analyze opportunity <b>→</b>';}
};
// Optional browser voice. Availability depends on browser and language pack.
$("mic").onclick=()=>{
 const SR=window.SpeechRecognition||window.webkitSpeechRecognition;
 if(!SR){alert("Voice input is not supported in this browser. Use Chrome or type the message.");return;}
 const r=new SR();const lang=$("language").value==="te"?"te-IN":"en-IN";r.lang=lang;r.interimResults=false;
 r.onresult=e=>{$("message").value+=($("message").value?" ":"")+e.results[0][0].transcript;};
 r.onerror=()=>alert("Voice recognition failed. Please type or try again.");
 r.start();
};

$("speak").onclick=()=>{
 const text=$("explanation").textContent;
 if(!("speechSynthesis" in window)){alert("Text-to-speech is not available in this browser.");return;}
 const utterance=new SpeechSynthesisUtterance(text);
 utterance.lang=$("language").value==="te"?"te-IN":"en-IN";
 window.speechSynthesis.cancel();window.speechSynthesis.speak(utterance);
};
