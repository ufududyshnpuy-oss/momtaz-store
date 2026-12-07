const cors = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "Content-Type, Authorization", "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS" };
const json=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{...cors,"Content-Type":"application/json; charset=utf-8"}});
const enc=s=>new TextEncoder().encode(s);
function b64(bytes){return btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
async function sign(payload,secret){const key=await crypto.subtle.importKey('raw',enc(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);return b64(await crypto.subtle.sign('HMAC',key,enc(payload)));}
async function tokenFor(secret){const exp=Date.now()+8*60*60*1000,payload=String(exp);return payload+'.'+await sign(payload,secret);}
async function validToken(req,secret){const t=(req.headers.get('Authorization')||'').replace(/^Bearer /,'');const [exp,sig]=t.split('.');if(!exp||!sig||Number(exp)<Date.now())return false;return (await sign(exp,secret))===sig;}
export default {
 async fetch(req,env){
  if(req.method==='OPTIONS')return new Response(null,{headers:cors});
  const u=new URL(req.url),p=u.pathname;
  try{
   if(p==='/api/login'&&req.method==='POST'){const {password}=await req.json();if(!env.ADMIN_PASSWORD||password!==env.ADMIN_PASSWORD)return json({error:'رمز عبور نادرست است.'},401);return json({token:await tokenFor(env.SESSION_SECRET)});}
   if(p==='/api/products'&&req.method==='GET'){const {results}=await env.DB.prepare('SELECT id,name,price,category,unit FROM products ORDER BY category,name').all();return json(results);}
   if(p==='/api/notices'&&req.method==='GET'){const {results}=await env.DB.prepare('SELECT id,title,body,active FROM notices ORDER BY id DESC').all();return json(results);}
   if(!await validToken(req,env.SESSION_SECRET))return json({error:'دسترسی مدیر تأیید نشد؛ دوباره وارد شوید.'},401);
   if(p==='/api/products'&&req.method==='POST'){const x=await req.json();if(!x.name||!Number.isFinite(Number(x.price))||Number(x.price)<0)return json({error:'نام و قیمت معتبر وارد کنید.'},400);const r=await env.DB.prepare('INSERT INTO products(name,price,category,unit) VALUES(?,?,?,?)').bind(x.name,Number(x.price),x.category||'سایر',x.unit||'').run();return json({ok:true,id:r.meta.last_row_id});}
   if(p.startsWith('/api/products/')&&req.method==='PUT'){const id=Number(p.split('/').pop()),x=await req.json();await env.DB.prepare('UPDATE products SET name=?,price=?,category=?,unit=? WHERE id=?').bind(x.name,Number(x.price),x.category||'سایر',x.unit||'',id).run();return json({ok:true});}
   if(p.startsWith('/api/products/')&&req.method==='DELETE'){await env.DB.prepare('DELETE FROM products WHERE id=?').bind(Number(p.split('/').pop())).run();return json({ok:true});}
   if(p==='/api/notices'&&req.method==='POST'){const x=await req.json();if(!x.title||!x.body)return json({error:'عنوان و متن اطلاعیه لازم است.'},400);await env.DB.prepare('INSERT INTO notices(title,body,active) VALUES(?,?,1)').bind(x.title,x.body).run();return json({ok:true});}
   if(p.startsWith('/api/notices/')&&req.method==='DELETE'){await env.DB.prepare('DELETE FROM notices WHERE id=?').bind(Number(p.split('/').pop())).run();return json({ok:true});}
   return json({error:'مسیر پیدا نشد.'},404);
  }catch(e){return json({error:'خطای سرور: '+e.message},500);}
 }
};