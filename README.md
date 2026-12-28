LABEACASH — PAKÈ KONPLÈ POU ENTEGRASYON
Dat: 28 desanm 2026

FICHYE
1. worker.js                  Cloudflare Worker API
2. index.html                 Sit LABEACASH pou Netlify
3. firebase-messaging-sw.js   Firebase Cloud Messaging Service Worker

NOUVO FONKSYON NAN PAKÈ SA A
- Mache koupon ak demann vant ant de kliyan.
- Vandè a rezève koupon yo lè li voye demann lan.
- Achtè a resevwa notifikasyon epi li dwe konfime oswa refize.
- Se apre konfimasyon sèlman lajan achtè a soti sou balans nòmal li.
- Vandè a resevwa pri koupon yo sou balans nòmal li.
- Pou chak koupon vandè a vann, achtè a resevwa 4 koupon.
- Pri chak kalite koupon kapab fikse pa Admin ROOT.
- Frè mache koupon an gen pwòp reglaj pa li: 50% LABEA, 50% fon prim pou menm kalite koupon an.
- Klasman Top 10 ak klasman jeneral pou chak kalite koupon, ak rechèch.
- Montan prim yo parèt; ROOT kapab peye chak gayan oswa peye tout ganyan yo.
- ROOT kapab kanpe konpetisyon an, peye prim, reset koupon tout kliyan yo epi relanse konpetisyon an.
- Mesaj anlè paj la: ROOT kapab ajoute plizyè mesaj, modifye yo oswa siprime yo.
- Balans koupon kliyan yo ak valè yo parèt nan mache koupon an.
- Frè referans: 50% pati Mikwokredi a antre sou balans nòmal referans lan.
- Depo ajan yo kounye a voye mwatye pati Mikwokredi a bay referans lan tou.
- Pataj ajan bòs/ajan default la ajiste 50/50.
- NIF verifye ankò nan tranzaksyon final enskripsyon an pou evite de kont itilize menm NIF.
- Ekriti Firestore yo rasanble pou gen yon sèl write pa dokiman nan chak tranzaksyon.

RÈG DISTRIBISYON FRÈ NÒMAL YO
San ajan:
- LABEA: 40%
- Mikwokredi: 60%
- Si kliyan an gen referans: mwatye pati Mikwokredi a ale sou balans nòmal referans lan.

Avèk ajan:
- LABEA: 10%
- Mikwokredi: 30%
- Pati ajan: 60%
- Si ajan an gen ajan bòs: pati ajan an separe 50/50 ant ajan an ak ajan bòs la.
- Si kliyan an gen referans: mwatye nan pati Mikwokredi a ale sou balans nòmal referans lan.

ROOT ka modifye pousantaj ki nan kontwòl pataj yo. Pousantaj yo dwe totalize 100% pou chak ka.

RÈG PRIM Koupon
Pou chak kalite koupon gen pwòp fon prim li. Sou frè acha-vant koupon:
- 50% ale dirèk nan balans sistèm LABEA.
- 50% ale nan fon prim kalite koupon sa a.
Pousantaj prim Top 10:
1ye 20%, 2yèm 15%, 3yèm 10%, 4yèm 10%, 5yèm 10%,
6yèm 10%, 7yèm 10%, 8yèm 5%, 9yèm 5%, 10yèm 5%.
Si pa gen 10 gayan, pati ki pa gen gayan rete nan fon prim lan. ROOT dwe peye tout prim ki genyen yo, epi itilize bouton transfè rès la pou voye rès fon ki pa gen gayan bay LABEA anvan reset.

ENSTALASYON
A. Cloudflare Worker
1. Fè yon kopi Worker aktyèl la.
2. Louvri Cloudflare Workers > Worker LABEACASH API.
3. Ranplase kòd Worker la ak tout kontni worker.js.
4. Verifye sekrè/variables sa yo rete konfigire:
   - FIREBASE_SERVICE_ACCOUNT
   - TURNSTILE_SECRET
   - FIREBASE_API_KEY
   - ROOT_EMAILS
   - ALLOWED_ORIGINS (mete https://labeacash.netlify.app)
5. Deploy Worker la.
6. Verifye URL API a reponn ak JSON.

B. Netlify
1. Fè yon kopi sit aktyèl la.
2. Mete index.html kòm paj prensipal la (rasin sit la).
3. Mete firebase-messaging-sw.js nan rasin sit la, menm nivo ak index.html.
4. Deploy sit la.
5. Verifye adrès sit la se https://labeacash.netlify.app.

C. Firebase Messaging
- Itilizatè a dwe konekte epi peze bouton Aktive notifikasyon.
- Verifye VAPID key la se menm kle ki nan Firebase Cloud Messaging Web Push certificates.
- Logo notifikasyon an sèvi ak URL imaj itilizatè a bay la.
- Sou Android, gwo imaj notifikasyon an ka parèt selon navigatè/OS; ti ikon sistèm nan ka toujou depann de ikon aplikasyon/navigatè a.

KONFIGIRASYON ROOT APRÈ DEPLOY
1. Antre sou kont ROOT.
2. Nan Kontwòl pousantaj frè, verifye pousantaj LABEA/Mikwokredi/ajan/ajan bòs.
3. Nan Frè endepandan, fikse frè couponMarket. Mete 0% si ou pa vle frè acha-vant koupon an, oswa chwazi pousantaj/montan fiks.
4. Nan Mache koupon — Kontwòl ROOT, mete pri chak koupon.
5. Peze Relanse konpetisyon an lè tout paramèt yo pare.
6. Teste ak de kont tès anvan itilizasyon reyèl.

RESET KONPETISYON
1. Kanpe konpetisyon an.
2. Rezoud/refize tout demann vant ki poko trete.
3. Peye tout prim ganyan yo.
4. Si gen lajan ki rete paske pa t gen 10 gayan, peze Transfere rès fon prim ki pa gen gayan bay LABEA.
5. Peze Kòmanse reset koupon tout kliyan yo. Sit la ap trete kont yo an gwoup jiskaske reset la fini.
6. Lè estati a tounen ready, ROOT kapab relanse konpetisyon an.

SA KI RETE POU FINI / VERIFYE
1. Lyen peman koupon yo: lyen senp ak QR gen koneksyon API; men seleksyon koupon nan lyen an ak livrezon koupon sou peman lyen an poko fini nan pakè sa a. Pa prezante couponLink kòm yon acha koupon ki fini.
2. Rechèch: rechèch la deja nan klasman Top 10 ak klasman jeneral; verifye epi ajoute menm kontwòl la nan tout lòt lis ki rete nan sit la.
3. Tès pwodiksyon obligatwa: enskripsyon ak NIF doub, frè san ajan/avèk ajan/ajan bòs/referans, vant koupon, refi acha, balans ki pa sifi, notifikasyon, peman prim, reset ak relansman.
4. Verifye règ sekirite Firestore yo: kliyan pa dwe kapab ekri dirèkteman nan balans, koupon, vant, fon prim, klasman oswa mesaj ROOT yo. Tout operasyon finansye dwe pase nan Worker la.
5. Pa gen okenn deplwaman otomatik ki fèt. Fichye sa yo poko teste kont pwojè Firebase/Cloudflare reyèl la.

ENPÒTAN
- Pa efase ansyen fichye yo anvan ou gen kopi sekirite.
- Pa itilize mache koupon an ak lajan reyèl anvan tès ak de kont tès.
- Pa pataje FIREBASE_SERVICE_ACCOUNT oswa lòt sekrè Worker yo.
