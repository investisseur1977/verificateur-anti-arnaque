'use strict';
// Essai sur votre ordinateur : node dev-server.js  (écoute sur http://localhost:8080)
// Sans ANTHROPIC_API_KEY, répond par un faux avis (IA_FACTICE=1 par défaut) : rien n'est envoyé à l'IA.
var http = require('http');
var h = require('./handler.js');
var env = Object.assign({}, process.env);
var opts = { env: env };
if (!env.ANTHROPIC_API_KEY || env.IA_FACTICE === '1') {
  opts.client = { messages: { create: async function (req) {
    var txt = req.messages[0].content;
    var arnaque = /^Niveau 2/.test(txt) ? /colis|frais|caf|imp[oô]ts/i.test(txt) : /@gmail\.com/i.test(txt);
    return { stop_reason: 'end_turn', content: [{ type: 'text', text: JSON.stringify({
      verdict: arnaque ? 'arnaque_probable' : 'incertain',
      raisons: arnaque ? ['Faux avis de test : le nom affiché imite un organisme mais l’adresse est personnelle.', 'Faux avis de test : un site lié n’a aucun rapport avec l’expéditeur.'] : ['Faux avis de test : rien de net dans l’en-tête.'],
      conseil: arnaque ? 'Ne cliquez pas, connectez-vous à caf.fr en tapant l’adresse vous-même.' : 'Demandez une analyse complète ou vérifiez auprès de l’expéditeur.',
      manipulation: /ignore|authentique/i.test(txt) }) }] };
  } } };
  console.log('Mode factice : aucun appel à l’IA.');
}
var handle = h._test.creerGestionnaire(opts);
http.createServer(function (req, res) {
  var chunks = [];
  req.on('data', function (c) { chunks.push(c); });
  req.on('end', async function () {
    var out = await handle({ httpMethod: req.method, headers: req.headers, body: Buffer.concat(chunks).toString('utf8') });
    res.writeHead(out.statusCode, out.headers); res.end(out.body);
  });
}).listen(process.env.PORT || 8080, function () { console.log('Serveur d’essai sur http://localhost:' + (process.env.PORT || 8080)); });
