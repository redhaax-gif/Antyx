'use strict';

window.scanMedia = async function (put, {displayDetails=false}={}) {
  function safePut(id, val, state) {
    try {
      put(id, String(val), state);
    } catch (_) {
      // Ignore callback failure to keep remaining checks running.
    }
  }

  function withTimeout(promise, ms) {
    let timer = null;
    const timeoutPromise = new Promise(function (_, reject) {
      timer = setTimeout(function () {
        const err = new Error('timeout');
        err.code = 'TIMEOUT';
        reject(err);
      }, ms);
    });
    return Promise.race([Promise.resolve(promise), timeoutPromise]).finally(function () {
      if (timer !== null) clearTimeout(timer);
    });
  }

  function isDeniedError(err) {
    return Boolean(err && (err.name === 'SecurityError' || err.name === 'NotAllowedError'));
  }

  async function queryPerm(name) {
    if (!navigator.permissions || typeof navigator.permissions.query !== 'function') {
      return { state: null, unsupported: true, timedOut: false };
    }
    try {
      const res = await withTimeout(navigator.permissions.query({ name: name }), 800);
      return {
        state: res && typeof res.state === 'string' ? res.state : null,
        unsupported: false,
        timedOut: false,
      };
    } catch (err) {
      if (err && err.code === 'TIMEOUT') {
        return { state: null, unsupported: false, timedOut: true };
      }
      return { state: null, unsupported: err?.name==='TypeError', timedOut: false, invalidName: err?.name==='TypeError' };
    }
  }

  // --- 71..74 : Canvas 2D ---
  let c2dCtx = null;
  let c2dCanvas = null;
  let pixelSample = null;
  let pixelBlocked = false;
  let pixelUnknown = false;

  try {
    c2dCanvas = document.createElement('canvas');
    c2dCanvas.width = 32;
    c2dCanvas.height = 32;
    c2dCtx = c2dCanvas && c2dCanvas.getContext ? c2dCanvas.getContext('2d') : null;
    if (!c2dCtx) {
      safePut(71, 'Contexte 2D indisponible', 'absent');
    } else {
      c2dCtx.fillStyle = 'rgb(42, 130, 210)';
      c2dCtx.fillRect(0, 0, 32, 32);
      try {
        pixelSample = c2dCtx.getImageData(4, 4, 1, 1).data;
        safePut(71, 'Dessin et lecture possibles', 'visible');
      } catch (err) {
        if (isDeniedError(err)) {
          pixelBlocked = true;
          safePut(71, 'Dessin possible, lecture bloquée', 'blocked');
        } else {
          pixelUnknown = true;
          safePut(71, 'Dessin possible, lecture en échec', 'unknown');
        }
      }
    }
  } catch (_) {
    safePut(71, 'Indéterminé', 'unknown');
  }

  try {
    if (!c2dCtx) {
      safePut(72, 'Contexte 2D absent', 'absent');
    } else if (pixelBlocked) {
      safePut(72, 'Lecture refusée', 'blocked');
    } else if (pixelUnknown) {
      safePut(72, 'Lecture non concluante', 'unknown');
    } else if (pixelSample && pixelSample.length >= 4) {
      const exact =
        pixelSample[0] === 42 &&
        pixelSample[1] === 130 &&
        pixelSample[2] === 210 &&
        pixelSample[3] === 255;
      safePut(72, exact ? 'Couleur synthétique exacte lue' : 'Pixels modifiés ou bruités', exact ? 'visible' : 'info');
    } else {
      safePut(72, 'Lecture non concluante', 'unknown');
    }
    pixelSample = null;
  } catch (_) {
    safePut(72, 'Indéterminé', 'unknown');
  }

  try {
    if (!c2dCanvas || !c2dCtx || typeof c2dCanvas.toDataURL !== 'function') {
      safePut(73, 'Export indisponible', 'absent');
    } else {
      let exported = '';
      try {
        exported = c2dCanvas.toDataURL('image/png');
        if (typeof exported === 'string' && exported.indexOf('data:image/png;base64,') === 0 && exported.length > 40) {
          safePut(73, 'Export PNG possible', 'visible');
        } else {
          safePut(73, 'Export vide ou altéré', 'info');
        }
      } catch (err) {
        safePut(73, isDeniedError(err) ? 'Export refusé' : 'Export en échec', isDeniedError(err) ? 'blocked' : 'unknown');
      }
      exported = '';
    }
  } catch (_) {
    safePut(73, 'Indéterminé', 'unknown');
  }

  try {
    if (!c2dCtx) {
      safePut(74, 'Contexte 2D absent', 'absent');
    } else if (pixelBlocked) {
      safePut(74, 'Lecture bloquée', 'blocked');
    } else if (pixelUnknown) {
      safePut(74, 'Lecture non concluante', 'unknown');
    } else {
      const drawSample = function () {
        const cv = document.createElement('canvas');
        cv.width = 24;
        cv.height = 24;
        const cx = cv.getContext('2d');
        cx.fillStyle = 'rgb(20, 90, 160)';
        cx.fillRect(0, 0, 24, 24);
        cx.fillStyle = 'rgb(230, 180, 90)';
        cx.fillRect(4, 4, 12, 12);
        return cx.getImageData(0, 0, 24, 24).data;
      };
      const a = drawSample();
      const b = drawSample();
      let same = a.length === b.length;
      for (let i = 0; same && i < a.length; i += 1) {
        if (a[i] !== b[i]) same = false;
      }
      safePut(74, same ? 'Deux lectures locales identiques' : 'Variation entre deux lectures', 'info');
    }
  } catch (_) {
    safePut(74, 'Indéterminé', 'unknown');
  }

  // --- 75..78 : WebGL & WebGL 2 ---
  let gl1 = null;
  let gl2 = null;
  let gl = null;
  let hasGlApi = false;

  try {
    hasGlApi =
      typeof window.WebGLRenderingContext !== 'undefined' ||
      typeof window.WebGL2RenderingContext !== 'undefined';
    const cv1 = document.createElement('canvas');
    const cv2 = document.createElement('canvas');
    let creationError = false;
    const onErr = function () { creationError = true; };
    if (typeof cv1.addEventListener === 'function') cv1.addEventListener('webglcontextcreationerror', onErr);
    if (typeof cv2.addEventListener === 'function') cv2.addEventListener('webglcontextcreationerror', onErr);
    try { gl1 = cv1.getContext('webgl') || cv1.getContext('experimental-webgl'); } catch (_) { gl1 = null; creationError = true; }
    try { gl2 = cv2.getContext('webgl2'); } catch (_) { gl2 = null; creationError = true; }
    gl = gl2 || gl1;
    if (gl1 && gl2) {
      safePut(75, 'WebGL 1 et WebGL 2 disponibles', 'visible');
    } else if (gl2) {
      safePut(75, 'WebGL 2 disponible (WebGL 1 indisponible)', 'visible');
    } else if (gl1) {
      safePut(75, 'WebGL 1 disponible (WebGL 2 indisponible)', 'visible');
    } else if (!hasGlApi) {
      safePut(75, 'API WebGL absente', 'absent');
    } else {
      safePut(
        75,
        creationError
          ? 'Contexte non disponible (erreur création ou désactivé)'
          : 'Contexte non disponible (désactivé ou sans rendu)',
        'unknown'
      );
    }
  } catch (_) {
    safePut(75, 'Indéterminé', 'unknown');
  }

  try {
    if (!gl) {
      safePut(76, hasGlApi ? 'Contexte WebGL non disponible' : 'API WebGL absente', hasGlApi ? 'unknown' : 'absent');
    } else {
      const dbg = typeof gl.getExtension === 'function' ? gl.getExtension('WEBGL_debug_renderer_info') : null;
      const unmasked = dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : null;
      const baseRenderer = gl.getParameter(gl.RENDERER);
      const detailed = typeof unmasked === 'string' && unmasked.trim().length > 0;
      if (detailed) {
        safePut(76, displayDetails ? unmasked : 'Chaînes détaillées exposées (masquées)', 'visible');
      } else if (typeof baseRenderer === 'string' && baseRenderer.trim().length > 0) {
        safePut(76, displayDetails ? baseRenderer : 'Chaînes génériques uniquement', 'info');
      } else {
        safePut(76, 'Informations de rendu non exposées', 'info');
      }
    }
  } catch (_) {
    safePut(76, 'Indéterminé', 'unknown');
  }

  try {
    if (!gl || typeof gl.getSupportedExtensions !== 'function') {
      safePut(77, hasGlApi ? 'Contexte WebGL non disponible' : 'API WebGL absente', hasGlApi ? 'unknown' : 'absent');
    } else {
      const exts = gl.getSupportedExtensions();
      const count = Array.isArray(exts) ? exts.length : 0;
      safePut(77, count > 0 ? count + ' extensions déclarées' : 'Aucune extension déclarée', count > 0 ? 'visible' : 'info');
    }
  } catch (_) {
    safePut(77, 'Indéterminé', 'unknown');
  }

  try {
    if (!gl) {
      safePut(78, hasGlApi ? 'Contexte WebGL non disponible' : 'API WebGL absente', hasGlApi ? 'unknown' : 'absent');
    } else {
      const maxTex = gl.getParameter(gl.MAX_TEXTURE_SIZE);
      const prec = typeof gl.getShaderPrecisionFormat === 'function'
        ? gl.getShaderPrecisionFormat(gl.FRAGMENT_SHADER, gl.HIGH_FLOAT)
        : null;
      const hasPrec = Boolean(prec && typeof prec.precision === 'number');
      const parts = [];
      if (typeof maxTex === 'number' && maxTex > 0) parts.push('texture max ' + maxTex + ' px');
      if (hasPrec) parts.push('précision shader exposée');
      safePut(78, parts.length ? parts.join(', ') : 'Limites non exposées', parts.length ? 'visible' : 'info');
    }
  } catch (_) {
    safePut(78, 'Indéterminé', 'unknown');
  }

  // Release temporary WebGL contexts cleanly to avoid exhausting browser context limits.
  for (const ctx of [gl1, gl2]) {
    try {
      const lose = ctx && typeof ctx.getExtension === 'function' ? ctx.getExtension('WEBGL_lose_context') : null;
      if (lose && typeof lose.loseContext === 'function') lose.loseContext();
    } catch (_) {
      // Ignore cleanup error.
    }
  }
  gl1 = null;
  gl2 = null;
  gl = null;

  // --- 79..80 : WebGPU ---
  let gpuAdapter = null;
  const hasGpuApi = Boolean(navigator.gpu && typeof navigator.gpu.requestAdapter === 'function');
  try {
    if (!hasGpuApi) {
      safePut(79, 'API WebGPU absente', 'absent');
    } else {
      gpuAdapter = await withTimeout(navigator.gpu.requestAdapter(), 1200);
      if (gpuAdapter) {
        safePut(79, 'Adaptateur WebGPU accessible', 'visible');
      } else {
        safePut(79, 'API présente, aucun adaptateur obtenu', 'unknown');
      }
    }
  } catch (err) {
    if (err && err.code === 'TIMEOUT') {
      safePut(79, 'Délai dépassé (adaptateur indéterminé)', 'unknown');
    } else if (isDeniedError(err)) {
      safePut(79, 'Adaptateur refusé', 'blocked');
    } else {
      safePut(79, 'Adaptateur indisponible', 'unknown');
    }
  }

  try {
    if (!hasGpuApi) {
      safePut(80, 'API WebGPU absente', 'absent');
    } else if (!gpuAdapter) {
      safePut(80, 'Adaptateur non obtenu', 'unknown');
    } else {
      const featCount = gpuAdapter.features && typeof gpuAdapter.features.size === 'number'
        ? gpuAdapter.features.size
        : 0;
      const hasLimits = Boolean(gpuAdapter.limits);
      safePut(80, featCount + ' fonctions' + (hasLimits ? ', limites exposées' : ''), 'visible');
    }
  } catch (_) {
    safePut(80, 'Indéterminé', 'unknown');
  }

  // --- 81..85 : Polices génériques et géométrie du texte (sans sondage de polices installées) ---
  try {
    if (!c2dCtx || typeof c2dCtx.measureText !== 'function') {
      safePut(81, 'Mesure Canvas indisponible', 'absent');
    } else {
      const widths = ['serif', 'sans-serif', 'monospace'].map(function (fam) {
        c2dCtx.font = '16px ' + fam;
        return Math.round(c2dCtx.measureText('Hamburgefonstiv').width * 100);
      });
      const distinct = new Set(widths).size;
      safePut(
        81,
        distinct > 1 ? 'Familles génériques distinctes mesurables' : 'Familles génériques uniformes',
        distinct > 1 ? 'visible' : 'info'
      );
    }
  } catch (_) {
    safePut(81, 'Indéterminé', 'unknown');
  }

  try {
    if (!c2dCtx || typeof c2dCtx.measureText !== 'function') {
      safePut(82, 'Mesure Canvas indisponible', 'absent');
    } else {
      c2dCtx.font = '16px sans-serif';
      const wA = c2dCtx.measureText('A').width;
      const wU = c2dCtx.measureText('\u2603').width;
      const diff = Number.isFinite(wA) && Number.isFinite(wU) && Math.abs(wA - wU) > 0.01;
      safePut(82, diff ? 'Différences de glyphes mesurables' : 'Largeurs de glyphes proches', diff ? 'visible' : 'info');
    }
  } catch (_) {
    safePut(82, 'Indéterminé', 'unknown');
  }

  let rectFirst = null;
  try {
    if (!document.body || typeof document.createElement !== 'function') {
      safePut(83, 'DOM indisponible', 'unknown');
    } else {
      const span = document.createElement('span');
      span.textContent = 'Mesure neutre 123';
      span.style.cssText = 'position:fixed;left:-9999px;top:0;visibility:hidden;font:16px sans-serif;';
      document.body.appendChild(span);
      try {
        rectFirst = span.getBoundingClientRect();
      } finally {
        span.remove();
      }
      if (rectFirst && rectFirst.width > 0) {
        const subpixel = (rectFirst.width % 1 !== 0) || (rectFirst.height % 1 !== 0);
        safePut(83, subpixel ? 'Fractions de pixel exposées' : 'Dimensions entières exposées', subpixel ? 'visible' : 'info');
      } else {
        safePut(83, 'Géométrie non mesurée', 'unknown');
      }
    }
  } catch (_) {
    safePut(83, 'Indéterminé', 'unknown');
  }

  let textMetricFirst = null;
  try {
    if (!c2dCtx || typeof c2dCtx.measureText !== 'function') {
      safePut(84, 'Mesure Canvas indisponible', 'absent');
    } else {
      c2dCtx.font = '16px sans-serif';
      const m = c2dCtx.measureText('neutre');
      textMetricFirst = m.width;
      const fine =
        typeof m.actualBoundingBoxAscent === 'number' ||
        (typeof m.width === 'number' && m.width % 1 !== 0);
      safePut(84, fine ? 'Métriques typographiques fines exposées' : 'Largeur basique exposée', fine ? 'visible' : 'info');
    }
  } catch (_) {
    safePut(84, 'Indéterminé', 'unknown');
  }

  try {
    if (!c2dCtx || textMetricFirst === null) {
      safePut(85, 'Mesure texte indisponible', 'absent');
    } else {
      c2dCtx.font = '16px sans-serif';
      const second = c2dCtx.measureText('neutre').width;
      const stable = Math.abs(second - textMetricFirst) < 1e-6;
      safePut(85, stable ? 'Rendu texte local stable' : 'Variation locale détectée', 'info');
    }
  } catch (_) {
    safePut(85, 'Indéterminé', 'unknown');
  }

  // --- 86..88 : Audio synthétique hors ligne (aucun micro, aucune lecture sonore) ---
  const OfflineCtx = window.OfflineAudioContext || window.webkitOfflineAudioContext || null;
  let audioRendered1 = null;
  let audioRate = null;
  let audioMaxCh = null;
  let audioTimedOut = false;

  async function renderSynthAudio() {
    const ctx = new OfflineCtx(1, 256, 44100);
    audioRate = ctx.sampleRate;
    audioMaxCh = ctx.destination && typeof ctx.destination.maxChannelCount === 'number'
      ? ctx.destination.maxChannelCount
      : null;
    const osc = ctx.createOscillator();
    osc.type = 'triangle';
    osc.frequency.value = 440;
    osc.connect(ctx.destination);
    osc.start(0);
    const buf = await withTimeout(ctx.startRendering(), 1500);
    return buf.getChannelData(0);
  }

  try {
    if (!OfflineCtx) {
      safePut(86, 'API audio hors ligne absente', 'absent');
    } else {
      audioRendered1 = await renderSynthAudio();
      safePut(
        86,
        audioRendered1 && audioRendered1.length > 0 ? 'Traitement synthétique possible' : 'Sortie audio vide',
        audioRendered1 && audioRendered1.length > 0 ? 'visible' : 'info'
      );
    }
  } catch (err) {
    if (err && err.code === 'TIMEOUT') {
      audioTimedOut = true;
      safePut(86, 'Délai dépassé (traitement audio indéterminé)', 'unknown');
    } else if (isDeniedError(err)) {
      safePut(86, 'Traitement audio bloqué', 'blocked');
    } else {
      safePut(86, 'Traitement audio en échec', 'unknown');
    }
  }

  try {
    if (!OfflineCtx) {
      safePut(87, 'API audio absente', 'absent');
    } else if (audioRate === null) {
      safePut(87, 'Paramètres audio non obtenus', 'unknown');
    } else {
      const chTxt = audioMaxCh !== null ? ', max ' + audioMaxCh + ' canaux' : '';
      safePut(87, audioRate + ' Hz' + chTxt, 'visible');
    }
  } catch (_) {
    safePut(87, 'Indéterminé', 'unknown');
  }

  try {
    if (!OfflineCtx) {
      safePut(88, 'API audio absente', 'absent');
    } else if (audioTimedOut || !audioRendered1) {
      safePut(88, 'Calcul audio non concluant', 'unknown');
    } else {
      const audioRendered2 = await renderSynthAudio();
      let identical = audioRendered1.length === audioRendered2.length;
      for (let i = 0; identical && i < audioRendered1.length; i += 1) {
        if (audioRendered1[i] !== audioRendered2[i]) identical = false;
      }
      audioRendered1 = null;
      safePut(88, identical ? 'Deux calculs locaux identiques' : 'Variation entre deux calculs', 'info');
    }
  } catch (_) {
    audioRendered1 = null;
    safePut(88, 'Calcul audio non concluant', 'unknown');
  }

  // --- 89..91 : Codecs & synthèse vocale ---
  try {
    const aEl = document.createElement('audio');
    if (!aEl || typeof aEl.canPlayType !== 'function') {
      safePut(89, 'Élément audio absent', 'absent');
    } else {
      const codecs = [
        'audio/ogg; codecs="vorbis"',
        'audio/mpeg',
        'audio/mp4; codecs="mp4a.40.2"',
        'audio/webm; codecs="opus"',
        'audio/flac',
      ];
      let ok = 0;
      for (let i = 0; i < codecs.length; i += 1) {
        if (aEl.canPlayType(codecs[i])) ok += 1;
      }
      safePut(89, ok + '/' + codecs.length + ' familles audio déclarées', ok > 0 ? 'visible' : 'info');
    }
  } catch (_) {
    safePut(89, 'Indéterminé', 'unknown');
  }

  try {
    const vEl = document.createElement('video');
    if (!vEl || typeof vEl.canPlayType !== 'function') {
      safePut(90, 'Élément vidéo absent', 'absent');
    } else {
      const codecs = [
        'video/mp4; codecs="avc1.42E01E"',
        'video/webm; codecs="vp9"',
        'video/webm; codecs="av01.0.04M.08"',
        'video/ogg; codecs="theora"',
      ];
      let ok = 0;
      for (let i = 0; i < codecs.length; i += 1) {
        if (vEl.canPlayType(codecs[i])) ok += 1;
      }
      safePut(90, ok + '/' + codecs.length + ' familles vidéo déclarées', ok > 0 ? 'visible' : 'info');
    }
  } catch (_) {
    safePut(90, 'Indéterminé', 'unknown');
  }

  try {
    if (!window.speechSynthesis || typeof window.speechSynthesis.getVoices !== 'function') {
      safePut(91, 'API synthèse vocale absente', 'absent');
    } else {
      const voices = window.speechSynthesis.getVoices();
      const n = Array.isArray(voices) ? voices.length : 0;
      const names = displayDetails && n ? voices.map(v => v.name).filter(Boolean).join(', ') : '';
      safePut(91, n > 0 ? n + ' voix déclarées' + (names ? ' · ' + names : '') : 'API présente, 0 voix listée', n > 0 ? 'visible' : 'info');
    }
  } catch (_) {
    safePut(91, 'Indéterminé', 'unknown');
  }

  // --- 92..103 : Permissions & interfaces matérielles (lecture seule, aucune capture) ---
  try {
    if (!navigator.mediaDevices || typeof navigator.mediaDevices.enumerateDevices !== 'function') {
      safePut(92, 'API périphériques absente', 'absent');
    } else {
      const devs = await withTimeout(navigator.mediaDevices.enumerateDevices(), 1200);
      const kinds = new Set();
      let labeled = false;
      const labels = [];
      for (let i = 0; i < devs.length; i += 1) {
        if (devs[i] && devs[i].kind) kinds.add(devs[i].kind);
        if (devs[i] && typeof devs[i].label === 'string' && devs[i].label.trim().length > 0) {
          labeled = true;
          if (displayDetails) labels.push(devs[i].label);
        }
      }
      if (kinds.size === 0) {
        safePut(92, '0 périphérique listé (masqué ou absent)', 'info');
      } else {
        safePut(
          92,
          kinds.size + ' catégories, ' + (labeled ? labels.join(', ') || 'libellés exposés' : 'libellés non fournis par le navigateur'),
          labeled ? 'visible' : 'info'
        );
      }
    }
  } catch (err) {
    if (err && err.code === 'TIMEOUT') {
      safePut(92, 'Délai dépassé (énumération indéterminée)', 'unknown');
    } else if (isDeniedError(err)) {
      safePut(92, 'Énumération refusée', 'blocked');
    } else {
      safePut(92, 'Énumération en échec', 'unknown');
    }
  }

  async function reportMediaPerm(id, permName, label) {
    try {
      const hasApi = Boolean(navigator.mediaDevices && typeof navigator.mediaDevices.getUserMedia === 'function');
      if (!hasApi) {
        safePut(id, 'API ' + label + ' absente', 'absent');
        return;
      }
      const q = await queryPerm(permName);
      if (q.timedOut) {
        safePut(id, 'Délai dépassé (statut indéterminé)', 'unknown');
      } else if (q.state === 'denied') {
        safePut(id, 'Permission refusée', 'blocked');
      } else if (q.state === 'granted') {
        safePut(id, 'Autorisé (aucune capture)', 'visible');
      } else if (q.state === 'prompt') {
        safePut(id, 'Demande possible (non ouverte)', 'info');
      } else {
        safePut(id, 'API présente, statut non consultable sur ce moteur', 'unknown');
      }
    } catch (_) {
      safePut(id, 'Indéterminé', 'unknown');
    }
  }

  await reportMediaPerm(93, 'microphone', 'micro');
  await reportMediaPerm(94, 'camera', 'caméra');

  try {
    if (!('geolocation' in navigator) || !navigator.geolocation) {
      safePut(95, 'API géolocalisation absente', 'absent');
    } else {
      const q = await queryPerm('geolocation');
      if (q.timedOut) {
        safePut(95, 'Délai dépassé (statut indéterminé)', 'unknown');
      } else if (q.state === 'denied') {
        safePut(95, 'Permission refusée', 'blocked');
      } else if (q.state === 'granted') {
        safePut(95, 'Autorisée (position non lue)', 'visible');
      } else if (q.state === 'prompt') {
        safePut(95, 'Demande possible (non sollicitée)', 'info');
      } else {
        safePut(95, 'API présente, statut non consultable', 'unknown');
      }
    }
  } catch (_) {
    safePut(95, 'Indéterminé', 'unknown');
  }

  try {
    if (typeof window.Notification === 'undefined') {
      safePut(96, 'API notifications absente', 'absent');
    } else {
      const p = window.Notification.permission;
      if (p === 'denied') {
        safePut(96, 'Notifications refusées', 'blocked');
      } else if (p === 'granted') {
        safePut(96, 'Autorisées (aucun envoi)', 'visible');
      } else if (p === 'default') {
        const q = await queryPerm('notifications');
        if (q.state === 'denied') safePut(96, 'Notifications refusées', 'blocked');
        else safePut(96, 'Demande possible', 'info');
      } else {
        safePut(96, 'Statut inconnu', 'unknown');
      }
    }
  } catch (_) {
    safePut(96, 'Indéterminé', 'unknown');
  }

  try {
    const hasBat = typeof navigator.getBattery === 'function';
    safePut(97, hasBat ? 'API présente (niveau non lu)' : 'API batterie absente', hasBat ? 'visible' : 'absent');
  } catch (_) {
    safePut(97, 'Indéterminé', 'unknown');
  }

  try {
    const hasBt = Boolean('bluetooth' in navigator && navigator.bluetooth);
    safePut(98, hasBt ? 'API présente (sans recherche)' : 'API Bluetooth absente', hasBt ? 'visible' : 'absent');
  } catch (_) {
    safePut(98, 'Indéterminé', 'unknown');
  }

  try {
    const hasMotion =
      typeof window.DeviceMotionEvent !== 'undefined' ||
      typeof window.DeviceOrientationEvent !== 'undefined' ||
      typeof window.Accelerometer !== 'undefined';
    safePut(99, hasMotion ? 'API mouvement déclarée (non lue)' : 'API capteurs absente', hasMotion ? 'visible' : 'absent');
  } catch (_) {
    safePut(99, 'Indéterminé', 'unknown');
  }

  try {
    if (!navigator.clipboard) {
      safePut(100, 'API presse-papiers absente', 'absent');
    } else {
      const q = await queryPerm('clipboard-read');
      if (q.timedOut) safePut(100, 'Délai dépassé (statut indéterminé)', 'unknown');
      else if (q.state === 'denied') safePut(100, 'Lecture refusée', 'blocked');
      else if (q.state === 'granted') safePut(100, 'Lecture autorisée (non lue)', 'visible');
      else if (q.state === 'prompt') safePut(100, 'Demande requise (non lue)', 'info');
      else if(q.invalidName){
        const write=await queryPerm('clipboard-write')
        if(write.invalidName)
          safePut(100,'API disponible · statuts clipboard-read et clipboard-write non pris en charge. Accès inconnu, contenu non lu.','absent')
        else safePut(100,'Statut de lecture indisponible · autorisation inconnue','unknown')
      }else safePut(100, 'API présente, statut non consultable', 'unknown');
    }
  } catch (_) {
    safePut(100, 'Indéterminé', 'unknown');
  }

  try {
    const hasScreen = Boolean(navigator.mediaDevices && typeof navigator.mediaDevices.getDisplayMedia === 'function');
    safePut(101, hasScreen ? 'API présente (sans sélecteur)' : 'API capture écran absente', hasScreen ? 'visible' : 'absent');
  } catch (_) {
    safePut(101, 'Indéterminé', 'unknown');
  }

  try {
    const hasUsb = Boolean('usb' in navigator && navigator.usb);
    const hasSerial = Boolean('serial' in navigator && navigator.serial);
    if (hasUsb && hasSerial) safePut(102, 'Interfaces USB et série présentes', 'visible');
    else if (hasUsb) safePut(102, 'Interface USB présente', 'visible');
    else if (hasSerial) safePut(102, 'Interface série présente', 'visible');
    else safePut(102, 'Interfaces USB et série absentes', 'absent');
  } catch (_) {
    safePut(102, 'Indéterminé', 'unknown');
  }

  try {
    const pol = document.permissionsPolicy || document.featurePolicy || null;
    if (!pol || typeof pol.allowedFeatures !== 'function') {
      safePut(103, 'Politique document non exposée', 'absent');
    } else {
      const allowed = pol.allowedFeatures();
      const total = typeof pol.features === 'function' ? pol.features().length : allowed.length;
      const restricted = Math.max(0, total - allowed.length);
      safePut(
        103,
        restricted > 0
          ? restricted + ' restrictions actives sur ' + total
          : total + ' fonctions autorisées par la politique',
        'info'
      );
    }
  } catch (_) {
    safePut(103, 'Indéterminé', 'unknown');
  }
};
