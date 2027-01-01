/* LABEACASH Firebase Cloud Messaging service worker */
importScripts('https://www.gstatic.com/firebasejs/10.12.2/firebase-app-compat.js');
importScripts('https://www.gstatic.com/firebasejs/10.12.2/firebase-messaging-compat.js');
firebase.initializeApp({
  apiKey: 'AIzaSyClPCzSdx1hmgPkHEEgDBVY_5dP0EVUn_k',
  authDomain: 'labea-sa.firebaseapp.com',
  projectId: 'labea-sa',
  messagingSenderId: '862183593354',
  appId: '1:862183593354:web:08885e2cc0f3459cbf2473'
});
const messaging = firebase.messaging();
const LOGO = 'https://i.postimg.cc/bwrxNDC1/Photoroom-20250221-084946.png';
messaging.onBackgroundMessage(payload => {
  const title = payload.notification?.title || 'LABEACASH';
  const options = {
    body: payload.notification?.body || 'Ou gen yon nouvo notifikasyon.',
    icon: LOGO,
    badge: LOGO,
    image: payload.notification?.image || LOGO,
    tag: String(payload.data?.eventId || payload.messageId || ((title + '|' + (payload.notification?.body || '')).slice(0, 180))),
    renotify: false,
    data: { url: payload.data?.url || '/' }
  };
  return self.registration.showNotification(title, options);
});
self.addEventListener('notificationclick', event => {
  event.notification.close();
  const target = new URL(event.notification.data?.url || '/', self.location.origin).href;
  event.waitUntil(clients.matchAll({ type: 'window', includeUncontrolled: true }).then(list => {
    for (const client of list) if (client.url.startsWith(self.location.origin) && 'focus' in client) return client.focus();
    return clients.openWindow(target);
  }));
});
