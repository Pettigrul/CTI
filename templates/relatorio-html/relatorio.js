/* Relatório HTML do harness de CTI: interação e gráficos, sem dependência e sem rede.
 * Lê os dados de <script id="dados" type="application/json"> (gerado por scripts/cti/relatorio_html.py). */
(function () {
  "use strict";
  var D = {};
  try { D = JSON.parse(document.getElementById("dados").textContent || "{}"); } catch (e) { D = {}; }
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
  var NS = "http://www.w3.org/2000/svg";
  var CAT = [1, 2, 3, 4, 5, 6, 7, 8].map(function (i) { return "var(--bv-color-viz-categorical-" + i + ")"; });
  var COR_AVAL = {
    maliciosa: "var(--bv-color-semantic-severity-critical-bg)",
    suspeita: "var(--bv-color-semantic-severity-high-bg)",
    benigna: "var(--bv-color-semantic-feedback-success-icon)",
    indeterminada: "var(--bv-color-viz-mono-3)",
    "sem avaliação": "var(--bv-color-viz-mono-2)",
    lacuna: "var(--bv-color-semantic-feedback-warning-icon)"
  };
  var COR_CONF = { confirmado: "var(--bv-color-viz-sequential-8)", provavel: "var(--bv-color-viz-sequential-5)", "nao-verificado": "var(--bv-color-viz-sequential-2)" };
  var ROT_CONF = { confirmado: "Confirmado", provavel: "Provável", "nao-verificado": "Não verificado" };

  function h(tag, attrs, filhos) {
    var el = document.createElement(tag);
    for (var k in attrs || {}) {
      if (attrs[k] == null || attrs[k] === false) continue;
      if (k === "text") el.textContent = attrs[k];
      else if (k.slice(0, 2) === "on") el.addEventListener(k.slice(2), attrs[k]);
      else el.setAttribute(k, attrs[k] === true ? "" : attrs[k]);
    }
    (filhos || []).forEach(function (f) { if (f != null) el.appendChild(typeof f === "string" ? document.createTextNode(f) : f); });
    return el;
  }
  function s(tag, attrs, filhos) {
    var el = document.createElementNS(NS, tag);
    for (var k in attrs || {}) {
      if (attrs[k] == null) continue;
      if (k === "text") el.textContent = attrs[k];
      else if (k.slice(0, 2) === "on") el.addEventListener(k.slice(2), attrs[k]);
      else el.setAttribute(k, attrs[k]);
    }
    (filhos || []).forEach(function (f) { if (f) el.appendChild(f); });
    return el;
  }
  function soma(xs) { return xs.reduce(function (a, b) { return a + b.n; }, 0); }
  function guardar(k, v) { try { localStorage.setItem("cti-rel-" + k, v); } catch (e) { /* file:// sem storage */ } }
  function ler(k) { try { return localStorage.getItem("cti-rel-" + k); } catch (e) { return null; } }
  function toast(msg) {
    var t = $(".toast"); t.textContent = msg; t.hidden = false;
    clearTimeout(toast._t); toast._t = setTimeout(function () { t.hidden = true; }, 1800);
  }
  function copiar(txt) {
    var ok = function () { toast("Copiado"); };
    if (navigator.clipboard && window.isSecureContext) { navigator.clipboard.writeText(txt).then(ok, fallback); } else fallback();
    function fallback() {
      var ta = h("textarea", { style: "position:fixed;opacity:0" }); ta.value = txt; document.body.appendChild(ta);
      ta.select(); try { document.execCommand("copy"); ok(); } catch (e) { toast("Não foi possível copiar"); } ta.remove();
    }
  }
  function baixar(nome, conteudo, tipo) {
    var url = URL.createObjectURL(new Blob([conteudo], { type: tipo || "text/plain;charset=utf-8" }));
    var a = h("a", { href: url, download: nome }); document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }
  function defang(v, tipo) {
    if (tipo === "hash") return v;
    return String(v).replace(/^http/i, "hxxp").replace(/\./g, "[.]").replace(/@/g, "[@]");
  }

  /* ---------- tema e visão ---------- */
  var raiz = document.documentElement;
  function aplicarTema(t) {
    raiz.setAttribute("data-theme", t); guardar("tema", t);
    var b = $("[data-tema]"); if (b) b.setAttribute("aria-pressed", t === "dark" ? "true" : "false");
  }
  var temaIni = ler("tema") || (window.matchMedia && matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  aplicarTema(temaIni);
  $("[data-tema]") && $("[data-tema]").addEventListener("click", function () {
    aplicarTema(raiz.getAttribute("data-theme") === "dark" ? "light" : "dark");
  });
  function aplicarVisao(v) {
    document.body.setAttribute("data-visao", v); guardar("visao", v);
    $$(".seg [data-visao]").forEach(function (b) { b.setAttribute("aria-pressed", b.getAttribute("data-visao") === v ? "true" : "false"); });
    $$("[data-toc] li").forEach(function (li) { li.hidden = v === "executiva" && li.hasAttribute("data-tecnico"); });
  }
  $$(".seg [data-visao]").forEach(function (b) { b.addEventListener("click", function () { aplicarVisao(b.getAttribute("data-visao")); }); });
  $("[data-imprimir]") && $("[data-imprimir]").addEventListener("click", function () { window.print(); });

  /* ---------- KPIs ---------- */
  var kp = $("[data-kpis]");
  (D.kpis || []).forEach(function (k) {
    kp.appendChild(h("div", { class: "kpi", style: k.cor ? "--kpi-cor:" + k.cor : null }, [
      h("div", { class: "kpi__rotulo", text: k.rotulo }),
      h("div", { class: "kpi__valor", text: String(k.valor) }),
      h("div", { class: "kpi__nota", text: k.nota || "" })
    ]));
  });

  /* ---------- sumário, scrollspy e progresso ---------- */
  var toc = $("[data-toc]");
  (D.toc || []).forEach(function (t) {
    var li = h("li", { "data-tecnico": t.tecnico || null }, [h("a", { href: "#" + t.id, text: t.titulo })]);
    toc.appendChild(li);
    (t.subs || []).forEach(function (sub) {
      toc.appendChild(h("li", { class: "n3", "data-tecnico": t.tecnico || null }, [h("a", { href: "#" + sub[0], text: sub[1] })]));
    });
  });
  aplicarVisao(ler("visao") || "tecnica");
  var links = $$("a", toc);
  var alvos = links.map(function (a) { return document.getElementById(a.getAttribute("href").slice(1)); });
  var barra = $(".progresso > span");
  var tick = false;
  function aoRolar() {
    tick = false;
    var y = window.scrollY, alt = document.documentElement.scrollHeight - innerHeight;
    barra.style.width = (alt > 0 ? Math.min(100, (y / alt) * 100) : 0) + "%";
    var atual = -1;
    for (var i = 0; i < alvos.length; i++) {
      if (alvos[i] && alvos[i].offsetParent !== null && alvos[i].getBoundingClientRect().top < 120) atual = i;
    }
    links.forEach(function (a, i) { if (i === atual) a.setAttribute("aria-current", "true"); else a.removeAttribute("aria-current"); });
  }
  window.addEventListener("scroll", function () { if (!tick) { tick = true; requestAnimationFrame(aoRolar); } }, { passive: true });
  aoRolar();

  /* ---------- busca no texto ---------- */
  var busca = $("[data-busca]");
  function limparMarcas() {
    $$("mark.achado").forEach(function (m) { var p = m.parentNode; p.replaceChild(document.createTextNode(m.textContent), m); p.normalize(); });
  }
  if (busca) busca.addEventListener("input", function () {
    limparMarcas();
    var q = busca.value.trim().toLowerCase();
    if (q.length < 3) return;
    var walker = document.createTreeWalker($(".corpo"), NodeFilter.SHOW_TEXT, {
      acceptNode: function (n) { return n.parentNode.closest("script,style,svg,button") ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT; }
    });
    var nos = [], n, primeiro = null;
    while ((n = walker.nextNode())) nos.push(n);
    nos.forEach(function (no) {
      var t = no.nodeValue, i = t.toLowerCase().indexOf(q);
      if (i < 0) return;
      var m = h("mark", { class: "achado" }, [t.substr(i, q.length)]);
      var depois = no.splitText(i); depois.nodeValue = depois.nodeValue.slice(q.length);
      no.parentNode.insertBefore(m, depois);
      if (!primeiro) primeiro = m;
    });
    if (primeiro) primeiro.scrollIntoView({ block: "center" });
  });

  /* ---------- popovers dos IDs ---------- */
  var pop = $(".pop");
  var ROT_TIPO = { afirmacao: "Afirmação", evidencia: "Evidência", lacuna: "Lacuna", linha: "Linha", hipotese: "Hipótese",
    passo: "Passo", resultado: "Resultado", transicao: "Transição", decisao: "Decisão", correcao: "Correção", artefato: "Artefato", fato: "Fato" };
  var CAMPOS_TOPO = ["texto", "titulo", "pergunta", "consulta", "fonte", "confianca", "avaliacao", "base", "classe", "status", "linha",
    "sustentada_por", "coletado_em", "dados_que_fechariam", "capacidade", "tipo_decisao", "justificativa"];
  /* texto com IDs do ledger viram refs clicáveis (abrem o próprio popover) */
  function comRefs(el, texto) {
    var rx = /(^|[^\w-])([LHPXEAGTDCRF]-\d{4})(?![\w-])/g, ult = 0, m;
    while ((m = rx.exec(texto))) {
      var ini = m.index + m[1].length;
      if (ini > ult) el.appendChild(document.createTextNode(texto.slice(ult, ini)));
      el.appendChild(h("button", { type: "button", class: "ref", "data-ref": m[2], text: m[2] }));
      ult = ini + m[2].length;
    }
    if (ult < texto.length) el.appendChild(document.createTextNode(texto.slice(ult)));
  }

  function abrirPop(btn) {
    var id = btn.getAttribute("data-ref"), r = (D.registros || {})[id];
    var dentro = pop.contains(btn), b = dentro && pop._de && document.contains(pop._de) ? pop._de.getBoundingClientRect() : btn.getBoundingClientRect();
    if (!dentro) pop._ancora = btn;
    pop.textContent = "";
    var cab = h("div", { class: "pop__cab" }, [h("span", { class: "pop__id", text: id }),
      h("span", { class: "pop__tipo", text: ROT_TIPO[(r && r.tipo) || btn.getAttribute("data-tipo")] || "" })]);
    pop.appendChild(cab);
    if (!r) {
      pop.appendChild(h("p", { class: "pop__texto", text: "Registro fora deste relatório (recorte, visão pública ou outro caso)." }));
    } else {
      var c = r.campos || {};
      if (c.confianca) cab.appendChild(h("span", { class: "chip", "data-v": c.confianca, text: ROT_CONF[c.confianca] || c.confianca }));
      if (c.avaliacao && /^(maliciosa|suspeita|benigna|indeterminada)/.test(c.avaliacao))
        cab.appendChild(h("span", { class: "chip", "data-v": c.avaliacao.split(/[ :]/)[0], text: c.avaliacao.split(/[ :]/)[0] }));
      var principal = c.texto || c.titulo || c.pergunta || c.nota;
      if (principal) pop.appendChild(h("p", { class: "pop__texto", text: principal }));
      var dl = h("dl");
      var chaves = CAMPOS_TOPO.filter(function (k) { return c[k] && ["texto", "titulo", "pergunta"].indexOf(k) < 0; })
        .concat(Object.keys(c).filter(function (k) { return CAMPOS_TOPO.indexOf(k) < 0 && k !== "nota"; })).slice(0, 12);
      chaves.forEach(function (k) {
        dl.appendChild(h("dt", { text: k.replace(/_/g, " ") }));
        var dd = h("dd"); comRefs(dd, String(c[k])); dl.appendChild(dd);
      });
      if (chaves.length) pop.appendChild(dl);
    }
    pop.hidden = false;
    var pw = pop.offsetWidth, ph = pop.offsetHeight;
    var x = Math.max(8, Math.min(b.left + scrollX, scrollX + innerWidth - pw - 8));
    var y = b.bottom + scrollY + 8;
    if (b.bottom + ph + 16 > innerHeight && b.top > ph + 16) y = b.top + scrollY - ph - 8;
    pop.style.left = x + "px"; pop.style.top = y + "px";
    pop._de = dentro ? pop._ancora : btn;
  }
  document.addEventListener("click", function (e) {
    var b = e.target.closest && e.target.closest(".ref");
    if (b) { e.preventDefault(); if (pop._de === b && !pop.hidden) { pop.hidden = true; pop._de = null; } else abrirPop(b); return; }
    if (!e.target.closest(".pop")) { pop.hidden = true; pop._de = null; }
  });
  document.addEventListener("keydown", function (e) { if (e.key === "Escape") { pop.hidden = true; if (pop._de) pop._de.focus(); pop._de = null; } });
  $$(".ref").forEach(function (b) { if (!(D.registros || {})[b.getAttribute("data-ref")]) b.setAttribute("data-orfa", ""); });

  /* ---------- tooltip dos gráficos ---------- */
  var tip = $(".tip");
  document.addEventListener("mousemove", function (e) {
    var t = e.target.closest && e.target.closest("[data-dica]");
    if (!t) { tip.hidden = true; return; }
    tip.textContent = t.getAttribute("data-dica"); tip.hidden = false;
    var x = e.clientX + 14, y = e.clientY + 14;
    if (x + tip.offsetWidth > innerWidth - 8) x = e.clientX - tip.offsetWidth - 14;
    if (y + tip.offsetHeight > innerHeight - 8) y = e.clientY - tip.offsetHeight - 14;
    tip.style.left = x + "px"; tip.style.top = y + "px";
  });

  /* ---------- tabelas ordenáveis e cópia de código ---------- */
  function chaveOrd(txt) {
    var t = txt.trim(), n = t.replace(/\./g, "").replace(",", ".").replace(/[%\s]/g, "");
    if (/^-?\d+(\.\d+)?$/.test(n)) return [0, parseFloat(n)];
    return [1, t.toLowerCase()];
  }
  function ordenavel(tabela) {
    $$("th[data-ordenavel]", tabela).forEach(function (th, col) {
      th.tabIndex = 0;
      function ordenar() {
        var asc = th.getAttribute("aria-sort") !== "ascending";
        $$("th", tabela).forEach(function (o) { o.removeAttribute("aria-sort"); });
        th.setAttribute("aria-sort", asc ? "ascending" : "descending");
        var tb = tabela.tBodies[0], linhas = Array.prototype.slice.call(tb.rows);
        linhas.sort(function (a, b) {
          var x = chaveOrd(a.cells[col] ? a.cells[col].textContent : ""), y = chaveOrd(b.cells[col] ? b.cells[col].textContent : "");
          var r = x[0] - y[0] || (x[1] < y[1] ? -1 : x[1] > y[1] ? 1 : 0);
          return asc ? r : -r;
        });
        linhas.forEach(function (l) { tb.appendChild(l); });
      }
      th.addEventListener("click", ordenar);
      th.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); ordenar(); } });
    });
  }
  $$("table.t[data-ordenavel]").forEach(ordenavel);
  $$(".corpo pre").forEach(function (pre) {
    pre.appendChild(h("button", { type: "button", class: "btn copiar", "aria-label": "Copiar código", text: "Copiar",
      onclick: function () { copiar(pre.querySelector("code").textContent); } }));
  });

  /* ---------- gráficos ---------- */
  function painel(titulo, sub, corpo, opts) {
    opts = opts || {};
    var cab = h("div", { class: "painel__cab" }, [h("div", {}, [h("h3", { text: titulo }), sub ? h("p", { class: "painel__sub", text: sub }) : null])]);
    if (opts.acoes) cab.appendChild(h("div", { class: "painel__acoes" }, opts.acoes));
    return h("div", { class: "painel", "data-tecnico": opts.tecnico || null, style: opts.largo ? "grid-column:1/-1" : null }, [cab, corpo]);
  }
  function vazio(txt) { return h("div", { class: "vazio", text: txt }); }

  function donut(dados, cores, rotulos, titulo) {
    var total = soma(dados);
    if (!total) return vazio("Sem afirmações registradas.");
    var R = 70, r = 46, cx = 90, cy = 90, a0 = -Math.PI / 2;
    var svg = s("svg", { class: "viz", viewBox: "0 0 180 180", role: "img", "aria-label": titulo });
    dados.forEach(function (d) {
      if (!d.n) return;
      var a1 = a0 + (d.n / total) * Math.PI * 2 - (d.n === total ? 0.0001 : 0);
      var g = a1 - a0 > Math.PI ? 1 : 0;
      var p = ["M", cx + R * Math.cos(a0), cy + R * Math.sin(a0), "A", R, R, 0, g, 1, cx + R * Math.cos(a1), cy + R * Math.sin(a1),
        "L", cx + r * Math.cos(a1), cy + r * Math.sin(a1), "A", r, r, 0, g, 0, cx + r * Math.cos(a0), cy + r * Math.sin(a0), "Z"].join(" ");
      svg.appendChild(s("path", { d: p, style: "fill:" + cores(d.k) + ";stroke:var(--s1);stroke-width:2",
        "data-dica": (rotulos[d.k] || d.k) + ": " + d.n + " (" + Math.round((d.n / total) * 100) + "%)" }));
      a0 = a1;
    });
    svg.appendChild(s("text", { x: cx, y: cy - 2, "text-anchor": "middle", class: "valor", style: "font-size:28px", text: String(total) }));
    svg.appendChild(s("text", { x: cx, y: cy + 18, "text-anchor": "middle", text: "afirmações" }));
    var leg = h("ul", { class: "legenda", style: "flex-direction:column" }, dados.map(function (d) {
      return h("li", {}, [h("i", { style: "background:" + cores(d.k) }), (rotulos[d.k] || d.k) + " · " + d.n + " (" + Math.round((d.n / total) * 100) + "%)"]);
    }));
    return h("div", { class: "donut" }, [svg, leg]);
  }

  function barras(dados, cor, titulo, unidade) {
    if (!dados.length) return vazio("Sem dados.");
    var max = Math.max.apply(null, dados.map(function (d) { return d.n; })) || 1;
    var total = soma(dados);
    return h("div", { class: "barras", role: "list", "aria-label": titulo }, dados.map(function (d, i) {
      var pct = Math.round((d.n / total) * 100);
      return h("div", { class: "barras__l", role: "listitem", "data-dica": d.k + ": " + d.n + " " + (unidade || "") + " (" + pct + "%)" }, [
        h("span", { class: "barras__rot", title: d.k, text: d.k }),
        h("span", { class: "barras__trilho" }, [h("span", { class: "barras__barra", style: "width:" + Math.max(1.5, (d.n / max) * 100) + "%;background:" + cor(d.k, i) })]),
        h("span", { class: "barras__n", text: String(d.n) })
      ]);
    }));
  }

  function linhaTempo(eventos, buracos) {
    if (!eventos.length) return vazio("Nenhuma afirmação com data do evento (ts_evento) nem vista de reconstrução.");
    buracos = buracos || [];
    var ts = eventos.map(function (e) { return Date.parse(e.ts); });
    var validos = ts.filter(function (t) { return !isNaN(t); });
    var wrap = h("div", { class: "tl" });
    var lista = h("ol", { class: "tl__lista" });
    if (validos.length >= 2) {
      var t0 = Math.min.apply(null, validos), t1 = Math.max.apply(null, validos), span = t1 - t0 || 1;
      var W = 900, H = 110, pad = 30;
      var svg = s("svg", { class: "viz", viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": "Linha do tempo" });
      buracos.forEach(function (g) {
        var a0 = Date.parse(g.de), a1 = Date.parse(g.ate);
        if (isNaN(a0) || isNaN(a1) || a1 < t0 || a0 > t1) return;
        var x0 = pad + ((Math.max(a0, t0) - t0) / span) * (W - 2 * pad), x1 = pad + ((Math.min(a1, t1) - t0) / span) * (W - 2 * pad);
        svg.appendChild(s("rect", { x: x0, y: 8, width: Math.max(2, x1 - x0), height: 64, class: "tl__buraco",
          "data-dica": "Sem telemetria de " + g.fonte + ": " + g.de + " → " + g.ate + " (" + g.horas + " h)" }));
      });
      svg.appendChild(s("line", { x1: pad, x2: W - pad, y1: 60, y2: 60, class: "grade-l", "stroke-width": 2 }));
      var fmt = function (t) { return new Date(t).toISOString().slice(0, 16).replace("T", " "); };
      svg.appendChild(s("text", { x: pad, y: 96, text: fmt(t0) }));
      svg.appendChild(s("text", { x: W - pad, y: 96, "text-anchor": "end", text: fmt(t1) }));
      var faixa = {};
      eventos.forEach(function (e, i) {
        if (isNaN(ts[i])) return;
        var x = pad + ((ts[i] - t0) / span) * (W - 2 * pad), b = Math.round(x / 14);
        faixa[b] = (faixa[b] || 0) + 1;
        var y = 60 - Math.min(faixa[b] - 1, 3) * 14;
        var c = s("circle", { cx: x, cy: y, r: 6, style: "fill:" + (COR_AVAL[e.avaliacao] || "var(--sb)") + ";stroke:var(--s1);stroke-width:2",
          "data-dica": e.ts + " · " + e.ref + " · " + e.texto, tabindex: 0,
          onclick: function () { var li = lista.children[i]; if (li) { li.scrollIntoView({ block: "center" }); li.classList.add("tl__alvo"); setTimeout(function () { li.classList.remove("tl__alvo"); }, 1600); } } });
        svg.appendChild(c);
      });
      wrap.appendChild(svg);
    }
    eventos.forEach(function (e) {
      lista.appendChild(h("li", { style: "--tl-cor:" + (COR_AVAL[e.avaliacao] || "var(--sb)") }, [
        h("div", { class: "tl__quando" }, [e.ts.replace("T", " ").replace(/\.000Z$/, "Z") + " ", e.fonte ? h("span", { class: "chip", text: e.fonte }) : null, e.fonte ? " " : null,
          e.ref ? h("button", { type: "button", class: "ref", "data-ref": e.ref, "data-tipo": e.tipo_ref || "afirmacao", text: e.ref }) : null,
          e.confianca ? " " : null, e.confianca ? h("span", { class: "chip", "data-v": e.confianca, text: ROT_CONF[e.confianca] || e.confianca }) : null]),
        h("p", { class: "tl__oque", text: e.texto })
      ]));
    });
    wrap.appendChild(lista);
    return wrap;
  }

  function matrizAttack(itens, taticas) {
    if (!itens.length) return vazio("Nenhuma técnica ATT&CK registrada nas afirmações.");
    var por = {};
    itens.forEach(function (it) { (por[it.tatica] = por[it.tatica] || []).push(it); });
    var ordem = (taticas || []).map(function (t) { return t.atalho; });
    Object.keys(por).forEach(function (k) { if (ordem.indexOf(k) < 0) ordem.push(k); });
    var nomes = {}; (taticas || []).forEach(function (t) { nomes[t.atalho] = t.nome; });
    var grade = h("div", { class: "attack", role: "list" });
    ordem.forEach(function (k) {
      if (!por[k]) return;
      var col = h("div", { class: "attack__col", role: "listitem" }, [h("h4", { text: nomes[k] || k })]);
      por[k].forEach(function (it) {
        col.appendChild(h("button", { type: "button", class: "attack__cel ref-like", "data-v": it.avaliacao || "",
          "data-dica": it.texto, onclick: function (e) { var b = h("button", { "data-ref": it.ref }); b.getBoundingClientRect = function () { return e.currentTarget.getBoundingClientRect(); }; abrirPop(b); e.stopPropagation(); } },
          [h("b", { text: it.tecnica || it.ref }), it.nome || it.texto.slice(0, 60)]));
      });
      grade.appendChild(col);
    });
    return grade;
  }

  function tabelaACH(a) {
    var hs = a.hipoteses || [], m = a.matriz || {};
    var ids = hs.map(function (x) { return typeof x === "string" ? x : x.id; });
    var rot = {}; hs.forEach(function (x) { if (typeof x !== "string") rot[x.id] = x.texto || x.id; });
    var evs = Object.keys(m);
    if (!evs.length) return vazio("Matriz ACH vazia.");
    var t = h("table", { class: "t ach" });
    t.appendChild(h("thead", {}, [h("tr", {}, [h("th", { text: "Evidência" })].concat(ids.map(function (i) {
      return h("th", { class: "num", title: rot[i] || i, text: i + (i === a.vencedora ? " ★" : "") });
    })).concat([h("th", { class: "num", text: "Diag." })]))]));
    var tb = h("tbody");
    evs.forEach(function (ev) {
      var linha = m[ev] || {};
      tb.appendChild(h("tr", {}, [h("td", {}, [h("button", { type: "button", class: "ref", "data-ref": ev, text: ev })])].concat(ids.map(function (i) {
        var v = String(linha[i] == null ? "" : linha[i]);
        return h("td", { class: "c", "data-m": v, text: v });
      })).concat([h("td", { class: "num", text: a.diagnosticidade && a.diagnosticidade[ev] != null ? String(a.diagnosticidade[ev]) : "" })])));
    });
    t.appendChild(tb);
    var rk = (a.ranking || []).map(function (r, i) {
      if (Array.isArray(r)) return r.join(": ");
      var id = r.hipotese || r.id || "?";
      var inc = r.inconsistencias != null ? r.inconsistencias : (r.inconsistencia != null ? r.inconsistencia : r.score);
      return (i + 1) + "º " + id + (r.papel ? " (" + r.papel + ")" : "") + ": " + inc + " inconsistência(s)"
        + (r.inconsistencias_diagnosticas != null ? ", " + r.inconsistencias_diagnosticas + " diagnóstica(s)" : "")
        + (r.consistencias != null ? ", " + r.consistencias + " consistência(s)" : "");
    });
    return h("div", {}, [h("div", { class: "tab-wrap" }, [t]),
      h("p", { class: "fonte", text: "I/II = inconsistente, C/CC = consistente, N = neutra. Ranking (menos inconsistente primeiro): " + (rk.join(" · ") || "—") })]);
  }

  /* ---------- grafo de força ---------- */
  function corTipo(tipo, mapa) {
    if (!(tipo in mapa)) mapa[tipo] = CAT[Object.keys(mapa).length % CAT.length];
    return mapa[tipo];
  }
  function grafo(dados, alt) {
    var nos = (dados.nos || []).map(function (n) { return Object.assign({}, n); });
    if (!nos.length) return vazio("Sem entidades relacionadas para desenhar.");
    var idx = {}; nos.forEach(function (n, i) { idx[n.id] = i; });
    var arestas = (dados.arestas || []).filter(function (a) { return a.de in idx && a.para in idx; })
      .map(function (a) { return Object.assign({}, a, { s: nos[idx[a.de]], t: nos[idx[a.para]] }); });
    var W = 900, H = alt || 520, cores = {}, avals = {};
    var grau = {}; arestas.forEach(function (a) { grau[a.de] = (grau[a.de] || 0) + 1; grau[a.para] = (grau[a.para] || 0) + 1; });
    nos.forEach(function (n, i) {
      var ang = (i / nos.length) * Math.PI * 2;
      n.x = W / 2 + Math.cos(ang) * 180 + (i % 7) * 3; n.y = H / 2 + Math.sin(ang) * 140 + (i % 5) * 3; n.vx = 0; n.vy = 0;
      n.r = 7 + Math.min(10, (grau[n.id] || 0) * 1.6);
    });
    var wrap = h("div", { class: "grafo" });
    var svg = s("svg", { viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": "Grafo de entidades e relações", style: "height:" + H + "px" });
    var defs = s("defs", {}, [s("marker", { id: "seta" + (grafo._n = (grafo._n || 0) + 1), viewBox: "0 0 10 10", refX: 10, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" },
      [s("path", { d: "M0,0 L10,5 L0,10 z", style: "fill:var(--bv-color-viz-axis)" })])]);
    var setaId = "seta" + grafo._n;
    svg.appendChild(defs);
    var cena = s("g"); svg.appendChild(cena);
    var gA = s("g"), gR = s("g"), gN = s("g"); cena.appendChild(gA); cena.appendChild(gR); cena.appendChild(gN);
    arestas.forEach(function (a) {
      a.el = s("line", { class: "aresta", "marker-end": "url(#" + setaId + ")", "data-causal": a.causal ? "1" : null,
        "data-dica": a.de + " —" + (a.rel || "") + "→ " + a.para + (a.ref ? " (" + a.ref + ")" : "") });
      gA.appendChild(a.el);
      if (a.rel) { a.rot = s("text", { class: "rot-aresta", "text-anchor": "middle", text: a.rel }); gR.appendChild(a.rot); }
    });
    nos.forEach(function (n) {
      var porAval = n.avaliacao && COR_AVAL[n.avaliacao];
      if (porAval) avals[n.avaliacao] = 1;
      var cor = porAval ? COR_AVAL[n.avaliacao] : corTipo(n.tipo || "?", cores);
      n.el = s("g", { class: "no", tabindex: 0, "data-dica": (n.tipo ? n.tipo + ": " : "") + n.rotulo + (n.ref ? " · " + n.ref : "") + (n.avaliacao ? " · " + n.avaliacao : "") });
      n.el.appendChild(s("circle", { r: n.r, style: "fill:" + cor }));
      var rot = String(n.rotulo); if (rot.length > 28) rot = rot.slice(0, 27) + "…";
      n.el.appendChild(s("text", { x: n.r + 4, y: 4, text: rot }));
      gN.appendChild(n.el);
    });
    // força simples: repulsão, molas, gravidade
    var alpha = 1;
    function passo() {
      var i, j, a, b, dx, dy, d2, d, f;
      for (i = 0; i < nos.length; i++) for (j = i + 1; j < nos.length; j++) {
        a = nos[i]; b = nos[j]; dx = b.x - a.x; dy = b.y - a.y; d2 = dx * dx + dy * dy || 0.01;
        if (d2 > 160000) continue;
        f = (1800 / d2) * alpha; d = Math.sqrt(d2);
        a.vx -= (dx / d) * f; a.vy -= (dy / d) * f; b.vx += (dx / d) * f; b.vy += (dy / d) * f;
      }
      arestas.forEach(function (e) {
        dx = e.t.x - e.s.x; dy = e.t.y - e.s.y; d = Math.sqrt(dx * dx + dy * dy) || 0.01;
        f = (d - 110) * 0.04 * alpha;
        e.s.vx += (dx / d) * f; e.s.vy += (dy / d) * f; e.t.vx -= (dx / d) * f; e.t.vy -= (dy / d) * f;
      });
      nos.forEach(function (n) {
        n.vx += (W / 2 - n.x) * 0.004 * alpha; n.vy += (H / 2 - n.y) * 0.006 * alpha;
        if (n.fixo) { n.vx = n.vy = 0; return; }
        n.vx *= 0.6; n.vy *= 0.6; n.x += n.vx; n.y += n.vy;
      });
      alpha *= 0.985;
    }
    function desenhar() {
      arestas.forEach(function (e) {
        var dx = e.t.x - e.s.x, dy = e.t.y - e.s.y, d = Math.sqrt(dx * dx + dy * dy) || 1;
        e.el.setAttribute("x1", e.s.x); e.el.setAttribute("y1", e.s.y);
        e.el.setAttribute("x2", e.t.x - (dx / d) * (e.t.r + 3)); e.el.setAttribute("y2", e.t.y - (dy / d) * (e.t.r + 3));
        if (e.rot) { e.rot.setAttribute("x", (e.s.x + e.t.x) / 2); e.rot.setAttribute("y", (e.s.y + e.t.y) / 2 - 4); }
      });
      nos.forEach(function (n) { n.el.setAttribute("transform", "translate(" + n.x + "," + n.y + ")"); });
    }
    var reduz = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduz) { for (var k = 0; k < 300; k++) passo(); desenhar(); }
    else { (function anima() { for (var k = 0; k < 2; k++) passo(); desenhar(); if (alpha > 0.02) requestAnimationFrame(anima); })(); }
    function reaquecer() { if (alpha < 0.1) { alpha = 0.3; (function anima() { passo(); desenhar(); if (alpha > 0.02) requestAnimationFrame(anima); })(); } }
    // zoom e pan
    var vista = { x: 0, y: 0, k: 1 };
    function aplicar() { cena.setAttribute("transform", "translate(" + vista.x + "," + vista.y + ") scale(" + vista.k + ")"); }
    function pt(e) { var r = svg.getBoundingClientRect(); return { x: ((e.clientX - r.left) / r.width) * W, y: ((e.clientY - r.top) / r.height) * H }; }
    svg.addEventListener("wheel", function (e) {
      e.preventDefault();
      var p = pt(e), k2 = Math.max(0.3, Math.min(4, vista.k * (e.deltaY < 0 ? 1.12 : 0.89)));
      vista.x = p.x - ((p.x - vista.x) / vista.k) * k2; vista.y = p.y - ((p.y - vista.y) / vista.k) * k2; vista.k = k2; aplicar();
    }, { passive: false });
    var arraste = null;
    svg.addEventListener("pointerdown", function (e) {
      var g = e.target.closest(".no"), p = pt(e);
      if (g) { var n = nos.filter(function (x) { return x.el === g; })[0]; arraste = { no: n, moveu: false }; n.fixo = true; }
      else arraste = { pan: true, x0: p.x - vista.x, y0: p.y - vista.y };
      svg.setPointerCapture(e.pointerId);
    });
    svg.addEventListener("pointermove", function (e) {
      if (!arraste) return;
      var p = pt(e);
      if (arraste.no) { arraste.moveu = true; arraste.no.x = (p.x - vista.x) / vista.k; arraste.no.y = (p.y - vista.y) / vista.k; desenhar(); reaquecer(); }
      else { vista.x = p.x - arraste.x0; vista.y = p.y - arraste.y0; aplicar(); }
    });
    svg.addEventListener("pointerup", function () {
      if (arraste && arraste.no && !arraste.moveu) focar(arraste.no);
      arraste = null;
    });
    function focar(n) {
      var ativo = wrap.classList.contains("foco") && wrap._foco === n;
      $$(".viz-ativo", svg).forEach(function (x) { x.classList.remove("viz-ativo"); });
      if (ativo) { wrap.classList.remove("foco"); wrap._foco = null; info.textContent = dica; return; }
      wrap.classList.add("foco"); wrap._foco = n; n.el.classList.add("viz-ativo");
      var viz = 0;
      arestas.forEach(function (e) {
        if (e.s === n || e.t === n) { e.el.classList.add("viz-ativo"); if (e.rot) e.rot.classList.add("viz-ativo"); e.s.el.classList.add("viz-ativo"); e.t.el.classList.add("viz-ativo"); viz++; }
      });
      info.textContent = (n.tipo ? n.tipo + ": " : "") + n.rotulo + " · " + viz + " relação(ões)" + (n.ref ? " · clique em " + n.ref + " no texto para os detalhes" : "");
      if (n.ref) { var b = h("button", { "data-ref": n.ref }); b.getBoundingClientRect = function () { return n.el.getBoundingClientRect(); }; abrirPop(b); }
    }
    nos.forEach(function (n) { n.el.addEventListener("keydown", function (e) { if (e.key === "Enter") focar(n); }); });
    var dica = "Arraste os nós, role para aproximar, clique num nó para destacar os vizinhos. Linha cheia: relação causal comprovada; tracejada: associação.";
    var info = h("div", { class: "grafo__info", text: dica });
    var ctl = h("div", { class: "grafo__ctl" }, [
      h("button", { type: "button", class: "btn", text: "Centralizar", onclick: function () { vista = { x: 0, y: 0, k: 1 }; aplicar(); } }),
      h("button", { type: "button", class: "btn", text: "Reorganizar", onclick: function () { nos.forEach(function (n) { n.fixo = false; }); alpha = 0.8; (function anima() { passo(); desenhar(); if (alpha > 0.02) requestAnimationFrame(anima); })(); } })
    ]);
    wrap.appendChild(svg); wrap.appendChild(ctl); wrap.appendChild(info);
    var tipos = Object.keys(cores);
    var cont = h("div", {}, [wrap]);
    var itens = Object.keys(COR_AVAL).filter(function (k) { return avals[k]; }).map(function (k) {
      return h("li", {}, [h("i", { style: "background:" + COR_AVAL[k] + ";border-radius:50%" }), "avaliação: " + k]);
    }).concat(tipos.map(function (t) { return h("li", {}, [h("i", { style: "background:" + cores[t] + ";border-radius:50%" }), (t === "?" ? "entidade" : t) + " (sem avaliação)"]); }));
    if (itens.length) cont.appendChild(h("ul", { class: "legenda" }, itens));
    return cont;
  }

  /* ---------- tabela de IOCs ---------- */
  function tabelaIOCs(alvo) {
    var iocs = D.iocs || [];
    var estado = { q: "", tipo: "", defang: true };
    var tipos = []; iocs.forEach(function (i) { if (tipos.indexOf(i.tipo) < 0) tipos.push(i.tipo); });
    var busca = h("input", { type: "search", placeholder: "Filtrar indicadores…", "aria-label": "Filtrar indicadores" });
    var filtros = h("div", { class: "filtro-tipo", role: "group", "aria-label": "Tipo de indicador" });
    [""].concat(tipos).forEach(function (t) {
      filtros.appendChild(h("button", { type: "button", "aria-pressed": t === "" ? "true" : "false", text: t || "todos",
        onclick: function (e) { estado.tipo = t; $$("button", filtros).forEach(function (b) { b.setAttribute("aria-pressed", b === e.currentTarget ? "true" : "false"); }); render(); } }));
    });
    var chkDef = h("input", { type: "checkbox", checked: true, onchange: function () { estado.defang = chkDef.checked; render(); } });
    var cont = h("span", { class: "contagem" });
    var visiveis = [];
    function csv() {
      var esc = function (v) { v = String(v == null ? "" : v); return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
      return ["tipo,valor,avaliacao,confianca,afirmacao,evidencias"].concat(visiveis.map(function (i) {
        return [i.tipo, estado.defang ? defang(i.valor, i.tipo) : i.valor, i.avaliacao, i.confianca, i.ref, (i.evidencias || []).join(" ")].map(esc).join(",");
      })).join("\n");
    }
    var barra = h("div", { class: "ferramentas" }, [busca, filtros,
      h("label", { class: "contagem" }, [chkDef, " defang"]),
      h("button", { type: "button", class: "btn", text: "Copiar lista", onclick: function () { copiar(visiveis.map(function (i) { return estado.defang ? defang(i.valor, i.tipo) : i.valor; }).join("\n")); } }),
      h("button", { type: "button", class: "btn", text: "Baixar CSV", onclick: function () { baixar(((D.meta || {}).id || "relatorio") + "-iocs.csv", csv(), "text/csv;charset=utf-8"); } }),
      cont]);
    var tabela = h("table", { class: "t", "data-ordenavel": "" });
    tabela.appendChild(h("thead", {}, [h("tr", {}, ["Indicador", "Tipo", "Avaliação", "Confiança", "Afirmação", "Evidências", ""].map(function (c, i) {
      return h("th", { scope: "col", "data-ordenavel": i < 6 ? "" : null, text: c });
    }))]));
    var tb = h("tbody"); tabela.appendChild(tb);
    function render() {
      var q = estado.q.toLowerCase();
      visiveis = iocs.filter(function (i) { return (!estado.tipo || i.tipo === estado.tipo) && (!q || (i.valor + " " + i.avaliacao + " " + i.ref).toLowerCase().indexOf(q) >= 0); });
      tb.textContent = "";
      visiveis.forEach(function (i) {
        var v = estado.defang ? defang(i.valor, i.tipo) : i.valor;
        tb.appendChild(h("tr", {}, [
          h("td", { class: "ioc-valor", text: v }),
          h("td", { text: i.tipo }),
          h("td", {}, [i.avaliacao ? h("span", { class: "chip", "data-v": i.avaliacao, text: i.avaliacao }) : h("span", { class: "contagem", text: i.extraido ? "no texto" : "—" })]),
          h("td", {}, [i.confianca ? h("span", { class: "chip", "data-v": i.confianca, text: ROT_CONF[i.confianca] || i.confianca }) : "—"]),
          h("td", {}, [i.ref ? h("button", { type: "button", class: "ref", "data-ref": i.ref, "data-orfa": (D.registros || {})[i.ref] ? null : "", text: i.ref }) : "—"]),
          h("td", {}, (i.evidencias || []).map(function (e) { return h("button", { type: "button", class: "ref", "data-ref": e, "data-tipo": "evidencia", text: e }); })),
          h("td", {}, [h("button", { type: "button", class: "mini", "aria-label": "Copiar " + v, text: "copiar", onclick: function () { copiar(v); } })])
        ]));
      });
      cont.textContent = visiveis.length + " de " + iocs.length;
    }
    busca.addEventListener("input", function () { estado.q = busca.value; render(); });
    render();
    alvo.appendChild(barra);
    alvo.appendChild(h("div", { class: "tab-wrap" }, [tabela]));
    ordenavel(tabela);
    if (D.legado) alvo.appendChild(h("p", { class: "fonte", text: "Extraídos do texto por padrão (relatório sem ledger). Confira antes de bloquear: podem incluir infraestrutura legítima citada como contexto." }));
  }
  $$("[data-iocs]").forEach(tabelaIOCs);

  /* ---------- panorama ---------- */
  var pan = $("#panorama");
  if (pan) {
    pan.appendChild(h("h2", { text: "Panorama visual" }));
    var g1 = h("div", { class: "paineis" });
    if ((D.confianca || []).length && soma(D.confianca))
      g1.appendChild(painel("Confiança das afirmações", "Quanto do relatório está confirmado, provável ou não verificado.",
        donut(D.confianca, function (k) { return COR_CONF[k]; }, ROT_CONF, "Confiança das afirmações")));
    if ((D.avaliacao || []).length)
      g1.appendChild(painel("Avaliação", "Veredito sobre cada entidade ou comportamento afirmado.",
        barras(D.avaliacao, function (k) { return COR_AVAL[k] || "var(--bv-color-viz-mono-3)"; }, "Avaliação das afirmações", "afirmação(ões)")));
    if ((D.fontes || []).length)
      g1.appendChild(painel("Evidências por fonte", "De onde veio a coleta registrada no ledger.",
        barras(D.fontes, function (k, i) { return CAT[i % CAT.length]; }, "Evidências por fonte", "evidência(s)"), { tecnico: true }));
    if ((D.tipos_ioc || []).length)
      g1.appendChild(painel("Indicadores por tipo", "Extraídos do texto do relatório.",
        barras(D.tipos_ioc, function (k, i) { return CAT[i % CAT.length]; }, "Indicadores por tipo", "indicador(es)")));
    (D.colunas || []).forEach(function (c) {
      g1.appendChild(painel(c.coluna, "Distribuição dos valores dessa coluna nas tabelas do relatório.",
        barras(c.valores, function (k, i) { var v = String(k).toLowerCase();
          if (/malic|cr[ií]tic|confirmad|alta|alto/.test(v)) return "var(--bv-color-semantic-severity-critical-bg)";
          if (/suspeit|m[ée]dia|m[ée]dio|prov[áa]vel/.test(v)) return "var(--bv-color-semantic-severity-high-bg)";
          if (/benign|baixa|baixo|leg[ií]tim/.test(v)) return "var(--bv-color-semantic-feedback-success-icon)";
          return CAT[i % CAT.length]; }, c.coluna, "linha(s)")));
    });
    if ((D.linhas || []).length) {
      var tl = h("table", { class: "t", "data-ordenavel": "" }, [h("thead", {}, [h("tr", {}, ["Linha", "Pergunta", "Cap.", "Status", "Veredito"].map(function (c) { return h("th", { "data-ordenavel": "", text: c }); }))])]);
      var tbl = h("tbody"); tl.appendChild(tbl);
      D.linhas.forEach(function (l) {
        tbl.appendChild(h("tr", {}, [h("td", {}, [h("button", { type: "button", class: "ref", "data-ref": l.id, text: l.id })]), h("td", { text: l.titulo }),
          h("td", { text: l.capacidade || "" }), h("td", { text: l.status || "" }), h("td", {}, [l.veredito ? h("span", { class: "chip", "data-v": l.veredito, text: l.veredito }) : "—"])]));
      });
      ordenavel(tl);
      g1.appendChild(painel("Linhas de investigação", "Cada pergunta aberta no caso e onde ela parou.", h("div", { class: "tab-wrap" }, [tl]), { largo: true }));
    }
    if (g1.children.length) pan.appendChild(g1);
    if ((D.timeline || []).length) pan.appendChild(painel("Linha do tempo",
      D.timeline_resumo || "Afirmações com data do evento. Clique num ponto para ir ao item.", linhaTempo(D.timeline, D.buracos)));
    if ((D.attack || []).length) pan.appendChild(painel("MITRE ATT&CK", "Técnicas observadas por tática. A borda indica a avaliação; tracejado é lacuna de cobertura.", matrizAttack(D.attack, D.taticas)));
    if (D.grafo && (D.grafo.nos || []).length) pan.appendChild(painel("Grafo de entidades", D.legado ? "Desenhado a partir do diagrama do relatório." : "Entidades das afirmações e as relações registradas no ledger.", grafo(D.grafo), { tecnico: false }));
    (D.ach || []).forEach(function (a) {
      pan.appendChild(painel("Análise de hipóteses concorrentes" + (a.linha ? " · " + a.linha : ""), "Vencedora: " + (a.vencedora || "—") + ". A hipótese com menos inconsistências sobrevive.", tabelaACH(a), { tecnico: true }));
    });
    if ((D.lacunas || []).length) {
      var ul = h("ul", { style: "margin:0;padding-left:20px" }, D.lacunas.map(function (g) {
        return h("li", {}, [h("button", { type: "button", class: "ref", "data-ref": g.id, "data-tipo": "lacuna", text: g.id }), " ", g.classe ? h("strong", { text: g.classe + ": " }) : null, g.texto]);
      }));
      pan.appendChild(painel("Lacunas nomeadas", "O que o relatório não pôde afirmar e por quê. Ausência de evidência não é negativa.", ul));
    }
    if (!pan.querySelector(".painel")) pan.remove();
  }
  // grafos mermaid no corpo (exceto o primeiro, se já está no panorama)
  $$(".grafo-md").forEach(function (el) {
    var g = (D.grafos_md || [])[+el.getAttribute("data-grafo")];
    if (g) el.appendChild(grafo(g, 420));
  });
  $$(".ref").forEach(function (b) { if (!(D.registros || {})[b.getAttribute("data-ref")]) b.setAttribute("data-orfa", ""); });
  aoRolar();
})();
