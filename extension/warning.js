'use strict';
var api = typeof browser !== 'undefined' ? browser : chrome;
var target = decodeURIComponent(location.hash.slice(1) || '');
var r = window.MSScam.analyzeUrl(target);
document.getElementById('url').textContent = target;
(r.signals || []).forEach(function (s) { var li = document.createElement('li'); li.textContent = s.reason; document.getElementById('reasons').appendChild(li); });
if (r.imitates) { var o = document.getElementById('official'); o.hidden = false; o.textContent = 'Le vrai site de « ' + r.imitates.name + ' » est ' + r.imitates.domain + ' : tapez cette adresse vous-même si vous devez vous y rendre.'; }
document.getElementById('back').addEventListener('click', function () { if (history.length > 1) history.back(); else window.close(); });
document.getElementById('go').addEventListener('click', function () {
  api.runtime.sendMessage({ type: 'ms-allow', url: target });
});
