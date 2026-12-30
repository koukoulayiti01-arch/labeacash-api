LABEACASH — MIZAJOU MACHE KOUPON OTOMATIK

FICHYE YO
- index.html : nouvo entèfas LABEACASH.
- worker.js  : nouvo Cloudflare Worker API.

SA NOU AJOUTE
1. Mache koupon otomatik:
   - Kliyan ka poste demann ACHTE oswa òf VANN.
   - Sistèm nan matche òf ki koresponn yo selon lòd yo te poste a (FIFO).
   - Match fèt sèlman pou menm kategori ak menm pri admin fikse a.
   - Vandè a rezève koupon li yo lè li poste. Si li anile oswa admin fèmen konpetisyon an, rès koupon ki pa vann yo retounen.
   - Lè match la fèt, achtè a peye otomatikman; vandè a resevwa lajan an.
   - Chak koupon vandè vann bay achtè a 4 koupon, menm jan ak ansyen règ la.
   - Si balans achtè a pa sifi lè match la rive, sistèm nan pa fè debi a. Òf la rete ouvè; achtè a ka mete lajan epi klike “Re-tcheke match otomatik”, oswa anile òf la.

2. Klasman acha kimilatif:
   - Klasman an konte kantite koupon vandè a vann/achtè a peye pou yo, pa kantite bonis ×4 achtè a resevwa ni balans li genyen kounye a.
   - Revann koupon pa diminye kantite acha ki konte.
   - Admin reset la rekòmanse kantite acha kimilatif yo ansanm ak balans koupon yo.
   - Ansyen tranzaksyon lc_sales ki te konfime epi ki gen kategori/kantite ladan yo antre nan klasman an. Ansyen tranzaksyon mache ki te sèlman anrejistre kòm lc_tx san kategori/kantite pa ka rekonstwi otomatikman.

3. Prim:
   - Admin ROOT ka mete non, valè, deskripsyon ak foto pou chak kategori: Or, Diamant, Univers, Multivers.
   - Foto a konprese nan navigatè a epi estoke nan Firestore; chwazi yon foto rezonab (pa twò gwo).
   - Prim espesyal kategori yo parèt anlè paj kliyan an, toupre enfòmasyon balans lan.
   - Fon prim Top 10 la rete separe: 1ye 20%, 2yèm 15%, 3yèm–7yèm 10% chak, 8yèm–10yèm 5% chak.
   - Montan Top 10 yo kalkile sou fon prim aktyèl kategori a, kidonk yo monte lè fon an monte. Apre konpetisyon an fèmen, montan gayan yo fikse pou peman.

4. Frè mache koupon:
   - 50% LABEA.
   - 50% fon prim kategori koupon an.
   - Pa gen pataj parennaj sou frè mache koupon an.

ENPÒTAN SOU DEPLOIMAN
1. Fè yon kopi sekirite ansyen index.html ak Worker ou anvan ou ranplase yo.
2. Sou Netlify, ranplase index.html aktyèl la ak fichye index.html ki nan pake sa a.
3. Sou Cloudflare Workers, ranplase kòd Worker API LABEACASH aktyèl la ak worker.js ki nan pake sa a, epi Deploy.
4. Pa kreye yon nouvo Worker. Sèvi ak Worker API aktyèl la:
   https://labeacash-api.labeabiznis.workers.dev
5. Pa efase ni chanje sekrè ki deja egziste yo:
   - FIREBASE_SERVICE_ACCOUNT
   - TURNSTILE_SECRET
   - FIREBASE_API_KEY
   - ROOT_EMAILS
   - ALLOWED_ORIGINS (oswa ALLOWED_ORIGIN)
6. Verifye ALLOWED_ORIGINS gen:
   https://labeacash.netlify.app
7. Nan panèl ROOT la, verifye pri koupon yo ak frè “couponMarket” la deja fikse. Si frè couponMarket la pa fikse, frè tranzaksyon an ap 0, kidonk fon prim lan pap ogmante.

NOUVO DONE FIRESTORE YO
Worker la ap kreye dokiman yo otomatikman lè yo nesesè:
- lc_coupon_orders/{id}
- lc_config/coupon_prize_or
- lc_config/coupon_prize_diamant
- lc_config/coupon_prize_univers
- lc_config/coupon_prize_multivers
Li itilize tou nouvo chan bought_or, bought_diamant, bought_univers, bought_multivers nan lc_users.
Pa bezwen kreye koleksyon sa yo manyèlman.

TÈS AK LIMIT
- Tès sentaks JavaScript Worker la pase.
- Tout blòk JavaScript nan index.html pase tès sentaks.
- Nou teste lojik yon match otomatik nan yon senaryo lokal: debi achtè, kredi vandè, kredi koupon ×4, epi pataj frè 50/50.
- Pa gen okenn deplwaman sou Netlify/Cloudflare ni tès tranzaksyon reyèl sou Firebase ki fèt nan pake sa a.
- Mache a trete jiska 50 match nan yon sèl tranzaksyon Worker pou respekte limit ekriti Firestore. Si gen anpil match, itilize “Re-tcheke match otomatik” pou kontinye.
- Si pri admin chanje pandan gen ansyen òf ouvè, òf ki gen ansyen pri a pa matche ak nouvo pri a. Moun nan ka anile ansyen òf la epi poste yon nouvo.
