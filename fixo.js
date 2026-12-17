// Cadena Desk — Copyright © 2026 Samuel Novaes. https://github.com/osamuelnovaes/cadena-desk
// Licença MIT (LICENSE e LICENCA.md).
//
// Link fixo do acesso permanente (#30), sem conta em serviço nenhum:
//   https://osamuelnovaes.github.io/cadena-desk/#<id>
// O programa do cliente publica o endereço atual do túnel num tópico público do ntfy.sh,
// assinado (ECDSA P-256) com a chave daquele computador. Esta página lê o tópico, confere
// que a chave bate com o id do link e que a assinatura é válida, e redireciona.
// O computador que já passou para o Cadena Desk novo (o da plataforma Cadena) não publica mais
// no ntfy.sh: a plataforma guarda o id deste link e responde o link dela, para onde a página vai.
// Roda no navegador (WebCrypto) e no Node (testes).
(function (raiz) {
  const ALFABETO = 'abcdefghjkmnpqrstuvwxyz23456789';
  const ID_RE = /^[a-hj-km-np-z2-9]{16}$/;
  const TUNEL_RE = /^https:\/\/[a-z0-9-]+\.trycloudflare\.com$/;
  const PLATAFORMA = 'https://digital.cadena.com.br';
  const PAGINA_RE = /^https:\/\/digital\.cadena\.com\.br\/desk\/dkl_[1-9A-HJ-NP-Za-km-z]{20}$/;
  const sutil = () => (raiz.crypto || globalThis.crypto).subtle;

  function deB64url(s) {
    const b = String(s).replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(b + '='.repeat((4 - (b.length % 4)) % 4));
    const u = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
    return u;
  }

  async function idDaChave(publicaB64) {
    const h = new Uint8Array(await sutil().digest('SHA-256', deB64url(publicaB64)));
    let s = '';
    for (let i = 0; i < 16; i++) s += ALFABETO[h[i] % ALFABETO.length];
    return s;
  }

  function textoAssinado({ id, url, em, nome }) {
    return `cadena-desk|1|${id}|${url}|${em}|${nome}`;
  }

  // Aviso publicado pelo programa → válido para este id?
  async function conferirAviso(a, id) {
    try {
      if (!a || a.v !== 1 || a.id !== id || typeof a.pub !== 'string' || typeof a.sig !== 'string') return false;
      if (typeof a.url !== 'string' || (a.url !== '' && !TUNEL_RE.test(a.url))) return false;
      if (typeof a.em !== 'number' || typeof a.nome !== 'string') return false;
      if ((await idDaChave(a.pub)) !== id) return false;
      const chave = await sutil().importKey('raw', deB64url(a.pub), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
      return await sutil().verify({ name: 'ECDSA', hash: 'SHA-256' }, chave, deB64url(a.sig), new TextEncoder().encode(textoAssinado(a)));
    } catch {
      return false;
    }
  }

  // Linhas do /json?poll=1 do ntfy → o aviso válido mais novo (ou null).
  async function escolherAviso(texto, id) {
    let melhor = null;
    for (const linha of String(texto).split('\n')) {
      if (!linha.trim()) continue;
      let a;
      try {
        const m = JSON.parse(linha);
        if (m.event !== 'message') continue;
        a = JSON.parse(m.message);
      } catch {
        continue;
      }
      if ((!melhor || a.em > melhor.em) && (await conferirAviso(a, id))) melhor = a;
    }
    return melhor;
  }

  // Link da plataforma para este id, ou null: computador ainda no Desk antigo (404), plataforma
  // fora do ar ou resposta estranha. Nos dois últimos casos a página segue pelo caminho antigo.
  async function linkDaPlataforma(id, fetchImpl = fetch) {
    if (!ID_RE.test(id)) return null;
    try {
      const r = await fetchImpl(`${PLATAFORMA}/desk/legacy/${id}`, { cache: 'no-store', signal: AbortSignal.timeout(8000) });
      if (r.status !== 200) return null;
      const { page } = await r.json();
      return typeof page === 'string' && PAGINA_RE.test(page) ? page : null;
    } catch {
      return null;
    }
  }

  const api = { ALFABETO, ID_RE, TUNEL_RE, PLATAFORMA, PAGINA_RE, idDaChave, textoAssinado, conferirAviso, escolherAviso, linkDaPlataforma };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else raiz.CadenaFixo = api;
})(typeof window !== 'undefined' ? window : globalThis);
