(function(){
const $=(s,r=document)=>r.querySelector(s),$$=(s,r=document)=>[...r.querySelectorAll(s)];
const calm=matchMedia('(prefers-reduced-motion: reduce)').matches;
/* theme + mobile drawer */
window.toggleTheme=()=>{const t=document.documentElement.dataset.theme=='dark'?'light':'dark';document.documentElement.dataset.theme=t;try{localStorage.theme=t}catch(e){}};
const side=$('.side');const mb=$('#menu');if(mb&&side){mb.onclick=()=>side.classList.toggle('open');$$('.side a').forEach(a=>a.addEventListener('click',()=>side.classList.remove('open')))}
/* 3D QR cubes: every .cube gets 6 faces drawn like QR codes */
function qrFace(seed){let s=seed*9301+49297;const r=()=>(s=(s*9301+49297)%233280)/233280;let h='';
 for(let y=0;y<9;y++)for(let x=0;x<9;x++){const corner=(x<3&&y<3)||(x>5&&y<3)||(x<3&&y>5);let on;
  if(corner){const cx=x<3?1:7,cy=y<3?1:7;on=!(x==cx&&y==cy)}else on=r()>.5;h+='<s class="'+(on?'k':'')+'"></s>'}return h}
$$('.cube').forEach(c=>{let h='';for(let i=0;i<6;i++)h+='<div class="f">'+qrFace(i+3)+'</div>';c.innerHTML=h});
/* count-up numbers + animated meters/bars */
function countUp(el){const to=parseFloat(el.dataset.count),dec=(el.dataset.count.split('.')[1]||'').length;if(calm||isNaN(to)){el.textContent=to.toFixed(dec);return}
 const t0=performance.now(),d=900;(function f(t){const p=Math.min(1,(t-t0)/d),e=1-Math.pow(1-p,3);el.textContent=(to*e).toFixed(dec);if(p<1)requestAnimationFrame(f)})(t0)}
const io=new IntersectionObserver(es=>es.forEach(e=>{if(!e.isIntersecting)return;const el=e.target;io.unobserve(el);
 if(el.dataset.count!==undefined)countUp(el);if(el.dataset.w!==undefined)requestAnimationFrame(()=>el.style.width=el.dataset.w+'%');if(el.classList.contains('reveal'))el.classList.add('in')}),{threshold:.1});
$$('[data-count],[data-w],.reveal').forEach(el=>io.observe(el));
/* 3D tilt on cards (mouse only) */
if(!calm&&matchMedia('(hover:hover)').matches)$$('.tilt').forEach(c=>{c.addEventListener('mousemove',e=>{const b=c.getBoundingClientRect(),x=(e.clientX-b.left)/b.width-.5,y=(e.clientY-b.top)/b.height-.5;c.style.transform=`perspective(800px) rotateY(${x*9}deg) rotateX(${-y*9}deg) translateZ(6px)`});c.addEventListener('mouseleave',()=>c.style.transform='')});
/* particle network background */
const cv=$('#fx');if(cv&&!calm){const x=cv.getContext('2d');let W,H,P=[],m={x:-999,y:-999};const N=innerWidth<700?28:64;
 const rs=()=>{W=cv.width=innerWidth;H=cv.height=innerHeight};rs();addEventListener('resize',rs);addEventListener('mousemove',e=>{m.x=e.clientX;m.y=e.clientY});
 for(let i=0;i<N;i++)P.push({x:Math.random()*W,y:Math.random()*H,vx:(Math.random()-.5)*.4,vy:(Math.random()-.5)*.4});
 (function loop(){if(!document.hidden){x.clearRect(0,0,W,H);for(const p of P){p.x+=p.vx;p.y+=p.vy;if(p.x<0||p.x>W)p.vx*=-1;if(p.y<0||p.y>H)p.vy*=-1;x.fillStyle='rgba(34,211,238,.8)';x.beginPath();x.arc(p.x,p.y,1.6,0,6.3);x.fill()}
  for(let i=0;i<N;i++)for(let j=i+1;j<N;j++){const a=P[i],b=P[j],d=Math.hypot(a.x-b.x,a.y-b.y);if(d<130){x.strokeStyle='rgba(99,140,255,'+(.28*(1-d/130))+')';x.beginPath();x.moveTo(a.x,a.y);x.lineTo(b.x,b.y);x.stroke()}}
  for(const p of P){const d=Math.hypot(p.x-m.x,p.y-m.y);if(d<150){x.strokeStyle='rgba(139,92,246,'+(.5*(1-d/150))+')';x.beginPath();x.moveTo(p.x,p.y);x.lineTo(m.x,m.y);x.stroke()}}}requestAnimationFrame(loop)})()}
/* humanizer: remember selected range, receive text from analyzer */
const ht=$('#htext');if(ht){const ss=$('#sel_start'),se=$('#sel_end'),info=$('#selinfo');
 const upd=()=>{const a=ht.selectionStart,b=ht.selectionEnd;if(b-a>=10){ss.value=a;se.value=b;info.textContent='Only the selected '+(b-a)+' characters will be rewritten.'}else{ss.value=-1;se.value=-1;info.textContent='Tip: select part of the text to rewrite only that part, or leave nothing selected to rewrite everything.'}};
 ['select','keyup','mouseup','touchend'].forEach(ev=>ht.addEventListener(ev,upd));ht.addEventListener('input',()=>{ss.value=-1;se.value=-1});
 try{const t=sessionStorage.getItem('sentinelText');if(t){ht.value=t;sessionStorage.removeItem('sentinelText')}}catch(e){}}
window.sendToHumanizer=t=>{try{sessionStorage.setItem('sentinelText',t)}catch(e){}location.href='/humanizer'};
const wc=$('[data-wc]');if(wc){const t=$(wc.dataset.wc);const f=()=>wc.textContent=(t.value.trim().split(/\s+/).filter(Boolean).length)+' words';t.addEventListener('input',f);f()}
})();
