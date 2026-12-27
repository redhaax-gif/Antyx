(function () {
  'use strict';

  function classifyError(err) {
    if (err && (err.name === 'SecurityError' || err.name === 'NotAllowedError')) {
      return { value: 'Accès refusé', state: 'blocked' };
    }
    return { value: 'Indéterminé', state: 'unknown' };
  }

  function safePut(put, id, fn) {
    try {
      var res = fn();
      put(id, res.value, res.state);
    } catch (err) {
      var fb = classifyError(err);
      put(id, fb.value, fb.state);
    }
  }

  async function safePutAsync(put, id, fn) {
    try {
      var res = await fn();
      put(id, res.value, res.state);
    } catch (err) {
      var fb = classifyError(err);
      put(id, fb.value, fb.state);
    }
  }

  function mm(query) {
    if (typeof window.matchMedia !== 'function') return null;
    try {
      return window.matchMedia(query).matches;
    } catch (_) {
      return null;
    }
  }

  function truncate(str, maxLen) {
    if (str.length <= maxLen) return str;
    return str.slice(0, maxLen - 1) + '…';
  }

  function formatUtcOffset(offsetMin) {
    if (offsetMin === 0) return 'UTC+00:00';
    var sign = offsetMin < 0 ? '+' : '-';
    var abs = Math.abs(offsetMin);
    var h = String(Math.floor(abs / 60)).padStart(2, '0');
    var m = String(abs % 60).padStart(2, '0');
    return 'UTC' + sign + h + ':' + m;
  }

  function runWorkerCheck() {
    return new Promise(function (resolve) {
      if (
        typeof Worker !== 'function' ||
        typeof Blob !== 'function' ||
        typeof URL === 'undefined' ||
        typeof URL.createObjectURL !== 'function'
      ) {
        resolve({ value: 'API absente', state: 'absent' });
        return;
      }

      var code =
        'self.onmessage = function () {' +
        '  try {' +
        '    self.postMessage({' +
        '      ua: String(navigator.userAgent || ""),' +
        '      lang: String(navigator.language || ""),' +
        '      cores: typeof navigator.hardwareConcurrency === "number" ? navigator.hardwareConcurrency : null,' +
        '      tz: new Date().getTimezoneOffset()' +
        '    });' +
        '  } catch (e) {' +
        '    self.postMessage({ err: true });' +
        '  }' +
        '};';

      var blobUrl = '';
      var worker = null;
      var done = false;
      var timer = null;

      function finish(res) {
        if (done) return;
        done = true;
        if (timer !== null) clearTimeout(timer);
        if (worker) {
          try { worker.terminate(); } catch (_) {}
        }
        if (blobUrl) {
          try { URL.revokeObjectURL(blobUrl); } catch (_) {}
        }
        resolve(res);
      }

      try {
        blobUrl = URL.createObjectURL(new Blob([code], { type: 'application/javascript' }));
        worker = new Worker(blobUrl);
      } catch (err) {
        finish(classifyError(err));
        return;
      }

      timer = setTimeout(function () {
        finish({ value: 'Délai dépassé', state: 'unknown' });
      }, 1500);

      worker.onmessage = function (ev) {
        var d = ev && ev.data;
        if (!d || d.err) {
          finish({ value: 'Réponse worker indisponible', state: 'unknown' });
          return;
        }
        var diffs = [];
        var mainUa = String(navigator.userAgent || '');
        var mainLang = String(navigator.language || '');
        var mainCores = typeof navigator.hardwareConcurrency === 'number' ? navigator.hardwareConcurrency : null;
        var mainTz = new Date().getTimezoneOffset();
        if (d.ua !== mainUa) diffs.push('UA');
        if (d.lang !== mainLang) diffs.push('langue');
        if (d.cores !== mainCores) diffs.push('cœurs');
        if (d.tz !== mainTz) diffs.push('fuseau');
        if (diffs.length === 0) {
          finish({ value: 'Actifs, cohérents (UA, langue, cœurs, fuseau)', state: 'info' });
        } else {
          finish({ value: 'Écart détecté (' + diffs.join(', ') + ')', state: 'visible' });
        }
      };

      worker.onerror = function () {
        finish({ value: 'Erreur ou blocage worker', state: 'unknown' });
      };

      try {
        worker.postMessage('ping');
      } catch (err) {
        finish(classifyError(err));
      }
    });
  }

  window.scanBrowser = async function (put) {
    if (typeof put !== 'function') {
      throw new TypeError('put doit être une fonction');
    }

    // --- Navigateur et système (IDs 33 à 46) ---

    // 33: Agent utilisateur JavaScript
    safePut(put, 33, function () {
      var ua = typeof navigator.userAgent === 'string' ? navigator.userAgent.trim() : '';
      if (!ua) return { value: 'Vide ou masqué', state: 'absent' };
      return { value: truncate(ua, 140), state: 'visible' };
    });

    // 34: Plateforme et famille du système
    safePut(put, 34, function () {
      var plat = typeof navigator.platform === 'string' ? navigator.platform.trim() : '';
      var chPlat =
        navigator.userAgentData && typeof navigator.userAgentData.platform === 'string'
          ? navigator.userAgentData.platform.trim()
          : '';
      if (!plat && !chPlat) return { value: 'Non déclarée', state: 'absent' };
      if (plat && chPlat && plat.toLowerCase() !== chPlat.toLowerCase()) {
        return { value: plat + ' (Client Hints : ' + chPlat + ')', state: 'visible' };
      }
      return { value: plat || chPlat, state: 'visible' };
    });

    // 35: Fournisseur et version
    safePut(put, 35, function () {
      var vendor = typeof navigator.vendor === 'string' ? navigator.vendor.trim() : '';
      var appVer = typeof navigator.appVersion === 'string' ? navigator.appVersion.trim() : '';
      if (!vendor && !appVer) return { value: 'Non exposés', state: 'absent' };
      var hasMinor = /\d+\.\d+\.\d+/.test(appVer);
      var vendorTxt = vendor ? 'Fournisseur : ' + truncate(vendor, 40) : 'Fournisseur vide';
      var verTxt = hasMinor ? 'version détaillée' : 'version générique';
      return {
        value: vendorTxt + ' ; ' + verTxt,
        state: vendor || hasMinor ? 'visible' : 'info'
      };
    });

    // 36: Marques et plateforme Client Hints
    safePut(put, 36, function () {
      var uad = navigator.userAgentData;
      if (!uad) return { value: 'API absente', state: 'absent' };
      var brands = Array.isArray(uad.brands)
        ? uad.brands
            .filter(function (b) { return b && b.brand && !/Not[^a-z]*Brand/i.test(b.brand); })
            .map(function (b) { return b.brand + (b.version ? ' ' + b.version : ''); })
        : [];
      var mob = typeof uad.mobile === 'boolean' ? (uad.mobile ? 'mobile : oui' : 'mobile : non') : 'mobile : inconnu';
      var plat = typeof uad.platform === 'string' && uad.platform.trim() ? uad.platform.trim() : 'plateforme vide';
      var brandTxt = brands.length > 0 ? brands.slice(0, 3).join(', ') : 'aucune marque';
      return {
        value: brandTxt + ' ; ' + plat + ' ; ' + mob,
        state: brands.length > 0 || plat !== 'plateforme vide' ? 'visible' : 'info'
      };
    });

    // 37: Architecture et modèle (sans enregistrer le nom du terminal)
    await safePutAsync(put, 37, async function () {
      var uad = navigator.userAgentData;
      if (!uad || typeof uad.getHighEntropyValues !== 'function') {
        return { value: 'API absente', state: 'absent' };
      }
      var data = await uad.getHighEntropyValues(['architecture', 'bitness', 'model', 'platformVersion']);
      var parts = [];
      if (data && data.architecture) parts.push('arch. ' + data.architecture);
      if (data && data.bitness) parts.push(data.bitness + ' bits');
      if (data && data.model) parts.push('modèle exposé');
      if (data && data.platformVersion) parts.push('version OS exposée');
      if (parts.length === 0) return { value: 'Aucune catégorie détaillée', state: 'info' };
      return { value: parts.join(', '), state: 'visible' };
    });

    // 38: Processeurs logiques
    safePut(put, 38, function () {
      var n = navigator.hardwareConcurrency;
      if (typeof n !== 'number' || !isFinite(n) || n <= 0) {
        return { value: 'API absente', state: 'absent' };
      }
      return { value: Math.round(n) + ' cœurs logiques (plafonnement possible)', state: 'visible' };
    });

    // 39: Mémoire déclarée
    safePut(put, 39, function () {
      var m = navigator.deviceMemory;
      if (typeof m !== 'number' || !isFinite(m) || m <= 0) {
        return { value: 'API absente', state: 'absent' };
      }
      return { value: 'Classe ~' + m + ' Go (estimée)', state: 'visible' };
    });

    // 40: Lecteur PDF intégré
    safePut(put, 40, function () {
      if (typeof navigator.pdfViewerEnabled !== 'boolean') {
        return { value: 'API absente', state: 'absent' };
      }
      return {
        value: navigator.pdfViewerEnabled ? 'Activé (déclaré)' : 'Désactivé (déclaré)',
        state: 'visible'
      };
    });

    // 41: Types MIME et modules déclarés
    safePut(put, 41, function () {
      var hasP = navigator.plugins && typeof navigator.plugins.length === 'number';
      var hasM = navigator.mimeTypes && typeof navigator.mimeTypes.length === 'number';
      if (!hasP && !hasM) return { value: 'API absente', state: 'absent' };
      var p = hasP ? navigator.plugins.length : 0;
      var m = hasM ? navigator.mimeTypes.length : 0;
      var note = p === 5 && m === 2 ? ' (liste standardisée)' : '';
      return {
        value: p + ' module(s), ' + m + ' type(s) MIME' + note,
        state: p > 0 || m > 0 ? 'visible' : 'info'
      };
    });

    // 42: Capacités HTML et CSS
    safePut(put, 42, function () {
      var supported = [];
      var cssOk = typeof CSS !== 'undefined' && typeof CSS.supports === 'function';
      if (cssOk && CSS.supports('display', 'grid')) supported.push('Grid');
      if (cssOk && CSS.supports('selector(:has(*))')) supported.push(':has');
      if (typeof WebAssembly === 'object') supported.push('Wasm');
      if (typeof OffscreenCanvas === 'function') supported.push('OffscreenCanvas');
      if (typeof SharedArrayBuffer === 'function') supported.push('SAB');
      var detail = supported.length > 0 ? ' (' + supported.join(', ') + ')' : '';
      return { value: supported.length + '/5' + detail, state: 'info' };
    });

    // 43: Workers
    await safePutAsync(put, 43, runWorkerCheck);

    // 44: État de connectivité
    safePut(put, 44, function () {
      if (typeof navigator.onLine !== 'boolean') {
        return { value: 'API absente', state: 'absent' };
      }
      return { value: navigator.onLine ? 'Déclaré en ligne' : 'Déclaré hors ligne', state: 'info' };
    });

    // 45: Qualité de réseau annoncée
    safePut(put, 45, function () {
      var c = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
      if (!c) return { value: 'API absente', state: 'absent' };
      var parts = [];
      if (typeof c.effectiveType === 'string' && c.effectiveType) parts.push(c.effectiveType);
      if (typeof c.downlink === 'number' && isFinite(c.downlink)) parts.push('~' + c.downlink + ' Mb/s');
      if (typeof c.rtt === 'number' && isFinite(c.rtt)) parts.push('RTT ' + c.rtt + ' ms');
      if (typeof c.saveData === 'boolean') parts.push('éco : ' + (c.saveData ? 'oui' : 'non'));
      if (parts.length === 0) return { value: 'API présente, valeurs vides', state: 'info' };
      return { value: parts.join(', '), state: 'visible' };
    });

    // 46: Précision numérique (résolution d’horloge sans empreinte)
    safePut(put, 46, function () {
      if (typeof performance === 'undefined' || typeof performance.now !== 'function') {
        return { value: 'Horloge haute précision absente', state: 'absent' };
      }
      var start = performance.now();
      var prev = start;
      var minDelta = Infinity;
      var ticks = 0;
      for (var i = 0; i < 4000; i++) {
        var cur = performance.now();
        var d = cur - prev;
        if (d > 0) {
          if (d < minDelta) minDelta = d;
          ticks++;
          if (ticks >= 3) break;
        }
        prev = cur;
        if (cur - start >= 15) break;
      }
      if (!isFinite(minDelta)) {
        return { value: 'Horloge fortement atténuée (> 15 ms)', state: 'info' };
      }
      if (minDelta < 0.1) {
        return { value: 'Horloge fine (~' + Number(minDelta.toFixed(3)) + ' ms)', state: 'visible' };
      }
      return { value: 'Horloge atténuée (~' + Number(minDelta.toFixed(2)) + ' ms)', state: 'info' };
    });

    // --- Langue et heure (IDs 47 à 53) ---

    // 47: Langue principale
    safePut(put, 47, function () {
      var lang = typeof navigator.language === 'string' ? navigator.language.trim() : '';
      if (!lang) return { value: 'Non déclarée', state: 'absent' };
      return { value: lang, state: 'visible' };
    });

    // 48: Ordre des langues
    safePut(put, 48, function () {
      var list = Array.isArray(navigator.languages) ? navigator.languages : null;
      if (!list || list.length === 0) return { value: 'Non déclarée', state: 'absent' };
      var head = list.slice(0, 6).join(', ');
      var suffix = list.length > 6 ? '…' : '';
      return { value: head + suffix + ' (' + list.length + ')', state: 'visible' };
    });

    // 49: Fuseau nommé
    safePut(put, 49, function () {
      if (typeof Intl === 'undefined' || typeof Intl.DateTimeFormat !== 'function') {
        return { value: 'API absente', state: 'absent' };
      }
      var tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
      if (typeof tz !== 'string' || !tz.trim()) return { value: 'Non exposé', state: 'absent' };
      return { value: tz.trim(), state: 'visible' };
    });

    // 50: Décalage UTC
    safePut(put, 50, function () {
      var off = new Date().getTimezoneOffset();
      if (typeof off !== 'number' || !isFinite(off)) return { value: 'Indéterminé', state: 'unknown' };
      return { value: formatUtcOffset(off), state: 'visible' };
    });

    // 51: Heure d’été
    safePut(put, 51, function () {
      var jan = new Date(2025, 0, 1).getTimezoneOffset();
      var jul = new Date(2025, 6, 1).getTimezoneOffset();
      if (!isFinite(jan) || !isFinite(jul)) return { value: 'Indéterminée', state: 'unknown' };
      var diff = Math.abs(jan - jul);
      if (diff === 0) {
        return { value: 'Aucune variation (' + formatUtcOffset(jan) + ')', state: 'info' };
      }
      return {
        value: 'Observée (janv. ' + formatUtcOffset(jan) + ', juil. ' + formatUtcOffset(jul) + ')',
        state: 'visible'
      };
    });

    // 52: Convention horaire (nécessite hour: 'numeric' pour exposer hourCycle/hour12)
    safePut(put, 52, function () {
      if (typeof Intl === 'undefined' || typeof Intl.DateTimeFormat !== 'function') {
        return { value: 'API absente', state: 'absent' };
      }
      var fmt = Intl.DateTimeFormat(undefined, { hour: 'numeric' });
      var opts = fmt.resolvedOptions();
      if (opts && typeof opts.hourCycle === 'string' && opts.hourCycle) {
        var label = (opts.hourCycle === 'h11' || opts.hourCycle === 'h12') ? '12 heures' : '24 heures';
        return { value: label + ' (' + opts.hourCycle + ')', state: 'visible' };
      }
      if (opts && typeof opts.hour12 === 'boolean') {
        return { value: opts.hour12 ? '12 heures' : '24 heures', state: 'visible' };
      }
      if (typeof fmt.formatToParts === 'function') {
        var parts = fmt.formatToParts(new Date(2025, 0, 1, 15, 0, 0));
        var hasDayPeriod = parts.some(function (p) { return p.type === 'dayPeriod'; });
        return { value: hasDayPeriod ? '12 heures' : '24 heures', state: 'visible' };
      }
      return { value: 'Indéterminée', state: 'unknown' };
    });

    // 53: Calendrier et numération
    safePut(put, 53, function () {
      if (typeof Intl === 'undefined' || typeof Intl.DateTimeFormat !== 'function') {
        return { value: 'API absente', state: 'absent' };
      }
      var opts = Intl.DateTimeFormat().resolvedOptions();
      var cal = opts && opts.calendar ? String(opts.calendar) : '';
      var num = opts && opts.numberingSystem ? String(opts.numberingSystem) : '';
      if (!cal && !num) return { value: 'Non exposés', state: 'absent' };
      return { value: (cal || '—') + ' / ' + (num || '—'), state: 'visible' };
    });

    // --- Écran et préférences (IDs 56 à 69) ---

    // 56: Dimensions de l’écran
    safePut(put, 56, function () {
      if (typeof screen === 'undefined' || typeof screen.width !== 'number' || typeof screen.height !== 'number') {
        return { value: 'API absente', state: 'absent' };
      }
      return { value: screen.width + ' × ' + screen.height + ' px CSS', state: 'visible' };
    });

    // 57: Espace utilisable
    safePut(put, 57, function () {
      if (typeof screen === 'undefined' || typeof screen.availWidth !== 'number' || typeof screen.availHeight !== 'number') {
        return { value: 'API absente', state: 'absent' };
      }
      var dw = typeof screen.width === 'number' ? screen.width - screen.availWidth : 0;
      var dh = typeof screen.height === 'number' ? screen.height - screen.availHeight : 0;
      var suffix = dw === 0 && dh === 0 ? ' (identique)' : ' (−' + dw + '×' + dh + ' px)';
      return {
        value: screen.availWidth + ' × ' + screen.availHeight + ' px' + suffix,
        state: 'visible'
      };
    });

    // 58: Dimensions de la fenêtre
    safePut(put, 58, function () {
      if (typeof window.innerWidth !== 'number' || typeof window.innerHeight !== 'number') {
        return { value: 'API absente', state: 'absent' };
      }
      var inner = window.innerWidth + '×' + window.innerHeight;
      var outer =
        typeof window.outerWidth === 'number' && typeof window.outerHeight === 'number'
          ? ', ext. ' + window.outerWidth + '×' + window.outerHeight
          : '';
      return { value: 'Int. ' + inner + outer + ' px', state: 'visible' };
    });

    // 59: Densité de pixels
    safePut(put, 59, function () {
      var dpr = window.devicePixelRatio;
      if (typeof dpr !== 'number' || !isFinite(dpr) || dpr <= 0) {
        return { value: 'API absente', state: 'absent' };
      }
      return { value: Number(dpr.toFixed(2)) + 'x (zoom inclus)', state: 'visible' };
    });

    // 60: Profondeur de couleur
    safePut(put, 60, function () {
      if (typeof screen === 'undefined' || typeof screen.colorDepth !== 'number') {
        return { value: 'API absente', state: 'absent' };
      }
      var pd = typeof screen.pixelDepth === 'number' ? screen.pixelDepth : screen.colorDepth;
      return { value: screen.colorDepth + ' bits (pixel : ' + pd + ' bits)', state: 'visible' };
    });

    // 61: Orientation
    safePut(put, 61, function () {
      if (typeof screen === 'undefined' || !screen.orientation) {
        return { value: 'API absente', state: 'absent' };
      }
      var t = String(screen.orientation.type || '');
      var label = t.indexOf('portrait') === 0 ? 'Portrait' : t.indexOf('landscape') === 0 ? 'Paysage' : (t || 'Inconnue');
      var angle = typeof screen.orientation.angle === 'number' ? ', ' + screen.orientation.angle + '°' : '';
      return { value: label + angle, state: 'visible' };
    });

    // 62: Plusieurs écrans (signal passif uniquement, aucune permission demandée)
    safePut(put, 62, function () {
      if (typeof screen === 'undefined' || typeof screen.isExtended !== 'boolean') {
        return { value: 'Signal non exposé', state: 'absent' };
      }
      return {
        value: screen.isExtended ? 'Plusieurs écrans détectés' : 'Écran unique déclaré',
        state: 'visible'
      };
    });

    // 63: Points de contact
    safePut(put, 63, function () {
      var mtp = navigator.maxTouchPoints;
      if (typeof mtp !== 'number' || !isFinite(mtp) || mtp < 0) {
        return { value: 'API absente', state: 'absent' };
      }
      return { value: Math.round(mtp) + ' point(s) de contact', state: 'visible' };
    });

    // 64: Pointeur et survol
    safePut(put, 64, function () {
      if (typeof window.matchMedia !== 'function') {
        return { value: 'API absente', state: 'absent' };
      }
      var ptr = mm('(pointer: fine)') ? 'fin' : mm('(pointer: coarse)') ? 'tactile' : mm('(pointer: none)') ? 'aucun' : 'inconnu';
      var hov = mm('(hover: hover)') ? 'survol actif' : mm('(hover: none)') ? 'sans survol' : 'survol inconnu';
      if (ptr === 'inconnu' && hov === 'survol inconnu') {
        return { value: 'Non exposé par CSS', state: 'unknown' };
      }
      return { value: 'Pointeur ' + ptr + ', ' + hov, state: 'visible' };
    });

    // 65: Gamme de couleurs
    safePut(put, 65, function () {
      if (typeof window.matchMedia !== 'function') {
        return { value: 'API absente', state: 'absent' };
      }
      var gamut = mm('(color-gamut: rec2020)') ? 'Rec.2020' : mm('(color-gamut: p3)') ? 'P3' : mm('(color-gamut: srgb)') ? 'sRGB' : 'inconnue';
      var dyn = mm('(dynamic-range: high)') ? 'HDR' : mm('(dynamic-range: standard)') ? 'standard' : 'inconnue';
      if (gamut === 'inconnue' && dyn === 'inconnue') {
        return { value: 'Non exposée', state: 'unknown' };
      }
      return { value: 'Gamme ' + gamut + ', plage ' + dyn, state: 'visible' };
    });

    // 66: Thème clair ou sombre
    safePut(put, 66, function () {
      if (typeof window.matchMedia !== 'function') {
        return { value: 'API absente', state: 'absent' };
      }
      if (mm('(prefers-color-scheme: dark)')) return { value: 'Sombre préféré', state: 'visible' };
      if (mm('(prefers-color-scheme: light)')) return { value: 'Clair préféré', state: 'visible' };
      if (mm('(prefers-color-scheme: no-preference)')) return { value: 'Aucune préférence', state: 'info' };
      return { value: 'Non pris en charge', state: 'absent' };
    });

    // 67: Animations réduites
    safePut(put, 67, function () {
      if (typeof window.matchMedia !== 'function') {
        return { value: 'API absente', state: 'absent' };
      }
      if (mm('(prefers-reduced-motion: reduce)')) return { value: 'Réduction demandée', state: 'visible' };
      if (mm('(prefers-reduced-motion: no-preference)')) return { value: 'Standard (aucune réduction)', state: 'visible' };
      return { value: 'Non pris en charge', state: 'absent' };
    });

    // 68: Contraste et couleurs forcées
    safePut(put, 68, function () {
      if (typeof window.matchMedia !== 'function') {
        return { value: 'API absente', state: 'absent' };
      }
      var contrast = mm('(prefers-contrast: more)')
        ? 'élevé'
        : mm('(prefers-contrast: less)')
          ? 'réduit'
          : mm('(prefers-contrast: custom)')
            ? 'personnalisé'
            : mm('(prefers-contrast: no-preference)')
              ? 'standard'
              : 'non géré';
      var forced = mm('(forced-colors: active)')
        ? 'oui'
        : mm('(forced-colors: none)')
          ? 'non'
          : 'non géré';
      if (contrast === 'non géré' && forced === 'non géré') {
        return { value: 'Non pris en charge', state: 'absent' };
      }
      return {
        value: 'Contraste : ' + contrast + ' ; couleurs forcées : ' + forced,
        state: 'visible'
      };
    });

    // 69: Transparence et économie de données
    safePut(put, 69, function () {
      if (typeof window.matchMedia !== 'function') {
        return { value: 'API absente', state: 'absent' };
      }
      var transp = mm('(prefers-reduced-transparency: reduce)')
        ? 'réduite'
        : mm('(prefers-reduced-transparency: no-preference)')
          ? 'standard'
          : 'non gérée';
      var data = mm('(prefers-reduced-data: reduce)')
        ? 'active'
        : mm('(prefers-reduced-data: no-preference)')
          ? 'standard'
          : 'non gérée';
      if (transp === 'non gérée' && data === 'non gérée') {
        return { value: 'Non pris en charge', state: 'absent' };
      }
      return {
        value: 'Transparence : ' + transp + ' ; éco. données : ' + data,
        state: 'visible'
      };
    });
  };
})();
