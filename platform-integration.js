/**
 * Stacknize / Gamebox Tournament Score Integration
 * ------------------------------------------------
 * Drop this SAME file into any HTML5 game (paste into ~200 games).
 *
 * Setup per game:
 *   1. Copy platform-integration.js next to index.html
 *   2. Add: <script src="platform-integration.js"></script>
 *   3. On game over call:
 *        PlatformIntegration.submitScore(finalScore, { time: playSeconds });
 *
 * URL formats supported:
 *   Path (spec):
 *     /tournaments/tournament/{tournament_id}/{gameName}/{gameId}/user/{encryptedUserId}
 *   Query (also accepted):
 *     ?tournamentId=&gameId=&userId=&platformId=&gameName=
 *
 * Encryption (confirmed by platform findings report):
 *   AES-128-CBC, PKCS7, IV = empty/zero bytes (CryptoJS.enc.Utf8.parse("")),
 *   infos JSON must be compact: {"score":N,"id":-1,"time":N}
 */
(function (global) {
  "use strict";

  var CONFIG = {
    // From Game_Score_Integration_Findings_Report_v2
    encryptionKey: "9p#Lr4!qX2@Fv8Jk",

    // AES-128-CBC + empty IV (16 zero bytes) — matches CryptoJS.enc.Utf8.parse("")
    cipher: "AES-CBC",

    // If true, also POST to /setgamescore/ after tournament submit
    // Platform confirmed game-end API is /settournamentscore/ only
    alsoSubmitGameScore: false,

    // Console logging for debugging iframe integration
    debug: true
  };

  var SESSION = {
    domain: "",
    tournamentId: "",
    gameId: "",
    gameName: "",
    encryptedUserId: "",
    platformId: "",
    playStartedAt: Date.now(),
    ready: false,
    lastError: null
  };

  function log() {
    if (!CONFIG.debug || !global.console) return;
    var args = Array.prototype.slice.call(arguments);
    args.unshift("[PlatformIntegration]");
    console.log.apply(console, args);
  }

  function warn() {
    if (!global.console) return;
    var args = Array.prototype.slice.call(arguments);
    args.unshift("[PlatformIntegration]");
    console.warn.apply(console, args);
  }

  /* -------------------- AES helpers (no external deps) -------------------- */

  function utf8Bytes(str) {
    if (global.TextEncoder) return new TextEncoder().encode(str);
    var out = [];
    for (var i = 0; i < str.length; i++) {
      var c = str.charCodeAt(i);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
      else out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    }
    return new Uint8Array(out);
  }

  function bytesToBase64(bytes) {
    var binary = "";
    for (var i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return global.btoa(binary);
  }

  function pkcs7Pad(data, blockSize) {
    var pad = blockSize - (data.length % blockSize);
    var out = new Uint8Array(data.length + pad);
    out.set(data);
    for (var i = data.length; i < out.length; i++) out[i] = pad;
    return out;
  }

  // Minimal AES-128 (ECB block) for CBC mode — enough for score payloads
  var SBOX = [
    99,124,119,123,242,107,111,197,48,1,103,43,254,215,171,118,202,130,201,125,250,89,71,240,173,212,162,175,156,164,114,192,183,253,147,38,54,63,247,204,52,165,229,241,113,216,49,21,4,199,35,195,24,150,5,154,7,18,128,226,235,39,178,117,9,131,44,26,27,110,90,160,82,59,214,179,41,227,47,132,83,209,0,237,32,252,177,91,106,203,190,57,74,76,88,207,208,239,170,251,67,77,51,133,69,249,2,127,80,60,159,168,81,163,64,143,146,157,56,245,188,182,218,33,16,255,243,210,205,12,19,236,95,151,68,23,196,167,126,61,100,93,25,115,96,129,79,220,34,42,144,136,70,238,184,20,222,94,11,219,224,50,58,10,73,6,36,92,194,211,172,98,145,149,228,121,231,200,55,109,141,213,78,169,108,86,244,234,101,122,174,8,186,120,37,46,28,166,180,198,232,221,116,31,75,189,139,138,112,62,181,102,72,3,246,14,97,53,87,185,134,193,29,158,225,248,152,17,105,217,142,148,155,30,135,233,206,85,40,223,140,161,137,13,191,230,66,104,65,153,45,15,176,84,187,22
  ];
  var RCON = [0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36];

  function aesKeySchedule128(keyBytes) {
    var w = new Uint8Array(176);
    w.set(keyBytes.subarray(0, 16));
    for (var i = 4; i < 44; i++) {
      var t = w.slice((i - 1) * 4, i * 4);
      if (i % 4 === 0) {
        t = new Uint8Array([
          SBOX[t[1]] ^ RCON[i / 4],
          SBOX[t[2]],
          SBOX[t[3]],
          SBOX[t[0]]
        ]);
      }
      for (var j = 0; j < 4; j++) w[i * 4 + j] = w[(i - 4) * 4 + j] ^ t[j];
    }
    return w;
  }

  function aesEncryptBlock(input, w) {
    var state = new Uint8Array(input);
    function addRoundKey(round) {
      for (var i = 0; i < 16; i++) state[i] ^= w[round * 16 + i];
    }
    function subBytes() {
      for (var i = 0; i < 16; i++) state[i] = SBOX[state[i]];
    }
    function shiftRows() {
      var t = state[1]; state[1] = state[5]; state[5] = state[9]; state[9] = state[13]; state[13] = t;
      t = state[2]; state[2] = state[10]; state[10] = t; t = state[6]; state[6] = state[14]; state[14] = t;
      t = state[15]; state[15] = state[11]; state[11] = state[7]; state[7] = state[3]; state[3] = t;
    }
    function xtime(a) { return ((a << 1) ^ ((a & 0x80) ? 0x1b : 0)) & 0xff; }
    function mixColumns() {
      for (var c = 0; c < 4; c++) {
        var i = c * 4;
        var a0 = state[i], a1 = state[i + 1], a2 = state[i + 2], a3 = state[i + 3];
        var u = a0 ^ a1 ^ a2 ^ a3;
        state[i] ^= u ^ xtime(a0 ^ a1);
        state[i + 1] ^= u ^ xtime(a1 ^ a2);
        state[i + 2] ^= u ^ xtime(a2 ^ a3);
        state[i + 3] ^= u ^ xtime(a3 ^ a0);
      }
    }
    addRoundKey(0);
    for (var round = 1; round < 10; round++) {
      subBytes();
      shiftRows();
      mixColumns();
      addRoundKey(round);
    }
    subBytes();
    shiftRows();
    addRoundKey(10);
    return state;
  }

  function aesCbcEncryptBase64(plainText, keyString) {
    var keyBytes = utf8Bytes(keyString);
    if (keyBytes.length < 16) {
      throw new Error("encryptionKey must be at least 16 characters");
    }
    // AES-128 key; IV = 16 zero bytes (CryptoJS.enc.Utf8.parse(""))
    var key16 = keyBytes.subarray(0, 16);
    var iv = new Uint8Array(16);
    var w = aesKeySchedule128(key16);
    var data = pkcs7Pad(utf8Bytes(plainText), 16);
    var out = new Uint8Array(data.length);
    var prev = iv.slice();
    for (var offset = 0; offset < data.length; offset += 16) {
      var block = new Uint8Array(16);
      for (var i = 0; i < 16; i++) block[i] = data[offset + i] ^ prev[i];
      var enc = aesEncryptBlock(block, w);
      out.set(enc, offset);
      prev = enc;
    }
    return bytesToBase64(out);
  }

  function encryptPayload(plainText) {
    if (!CONFIG.encryptionKey) {
      throw new Error("CONFIG.encryptionKey is empty — paste the key from the platform team");
    }
    // Allow override if platform uses CryptoJS globally with a different scheme
    if (typeof CONFIG.customEncrypt === "function") {
      return CONFIG.customEncrypt(plainText, CONFIG.encryptionKey);
    }
    if (global.CryptoJS && CONFIG.useCryptoJS) {
      var key = global.CryptoJS.enc.Utf8.parse(CONFIG.encryptionKey.substring(0, 16));
      var iv = global.CryptoJS.enc.Utf8.parse("");
      return global.CryptoJS.AES.encrypt(plainText, key, {
        iv: iv,
        mode: global.CryptoJS.mode.CBC,
        padding: global.CryptoJS.pad.Pkcs7
      }).ciphertext.toString(global.CryptoJS.enc.Base64);
    }
    return aesCbcEncryptBase64(plainText, CONFIG.encryptionKey);
  }

  /* -------------------- URL parsing -------------------- */

  function pathSegments(pathname) {
    return String(pathname || "")
      .split("/")
      .filter(function (p) { return p.length > 0; });
  }

  function queryParams() {
    var out = {};
    var search = global.location && global.location.search ? global.location.search.substring(1) : "";
    if (!search) return out;
    search.split("&").forEach(function (pair) {
      if (!pair) return;
      var parts = pair.split("=");
      var k = decodeURIComponent(parts[0] || "");
      var v = decodeURIComponent(parts.slice(1).join("=") || "");
      out[k] = v;
    });
    return out;
  }

  /**
   * Spec path:
   *   .../tournaments/tournament/{tournament_id}/{gameName}/{gameId}/user/{encryptedUserId}
   * Also accepts query: tournamentId, gameId, userId, platformId, gameName
   */
  function parseUrl(href) {
    var loc = global.location || {};
    var url;
    try {
      url = href ? new URL(href, loc.href) : new URL(loc.href);
    } catch (e) {
      url = loc;
    }

    var parts = pathSegments(url.pathname || loc.pathname || "");
    var q = queryParams();
    var result = {
      domain: (url.origin || loc.origin || "").replace(/\/$/, ""),
      tournamentId: "",
      gameName: "",
      gameId: "",
      encryptedUserId: "",
      platformId: ""
    };

    var tIndex = parts.indexOf("tournament");
    var userIndex = parts.indexOf("user");

    if (tIndex >= 0 && parts[tIndex + 1]) {
      result.tournamentId = parts[tIndex + 1];
      if (parts[tIndex + 2]) result.gameName = parts[tIndex + 2];
      if (parts[tIndex + 3]) result.gameId = parts[tIndex + 3];
    }
    if (userIndex >= 0 && parts[userIndex + 1]) {
      result.encryptedUserId = parts[userIndex + 1];
    }

    // Query fallback / override
    result.tournamentId = q.tournamentId || q.tournament_id || result.tournamentId;
    result.gameId = q.gameId || q.game_id || result.gameId;
    result.gameName = q.gameName || q.game_name || result.gameName;
    result.encryptedUserId =
      q.userId || q.user_id || q.encryptedUserId || q.userhashvalue || result.encryptedUserId;
    result.platformId = q.platformId || q.platform_id || result.platformId;

    if (q.domain) result.domain = String(q.domain).replace(/\/$/, "");

    return result;
  }

  function init(optionalHref) {
    var parsed = parseUrl(optionalHref);
    SESSION.domain = parsed.domain;
    SESSION.tournamentId = parsed.tournamentId;
    SESSION.gameId = parsed.gameId;
    SESSION.gameName = parsed.gameName;
    SESSION.encryptedUserId = parsed.encryptedUserId;
    SESSION.platformId = parsed.platformId;
    SESSION.playStartedAt = Date.now();
    SESSION.ready = !!(SESSION.domain && SESSION.encryptedUserId);
    SESSION.lastError = null;

    if (!SESSION.encryptedUserId) {
      warn("Missing encrypted user id in URL. Score API will be skipped until present.");
      warn("Expected path .../user/{encryptedUserId} or ?userId=");
    }
    if (!SESSION.tournamentId) {
      log("No tournamentId — tournament score API will be skipped; game score API still available.");
    }

    log("Initialized", {
      domain: SESSION.domain,
      tournamentId: SESSION.tournamentId,
      gameId: SESSION.gameId,
      gameName: SESSION.gameName,
      platformId: SESSION.platformId,
      hasUser: !!SESSION.encryptedUserId,
      pathParts: pathSegments((global.location && global.location.pathname) || "").length
    });

    return getContext();
  }

  function getContext() {
    return {
      domain: SESSION.domain,
      tournamentId: SESSION.tournamentId,
      gameId: SESSION.gameId,
      gameName: SESSION.gameName,
      encryptedUserId: SESSION.encryptedUserId,
      platformId: SESSION.platformId,
      ready: SESSION.ready,
      lastError: SESSION.lastError
    };
  }

  function buildInfos(score, options) {
    options = options || {};
    var elapsed =
      typeof options.time === "number"
        ? options.time
        : Math.max(0, Math.round((Date.now() - SESSION.playStartedAt) / 1000));

    // Platform sample (compact only): {"score":130,"id":-1,"time":14}
    var infos = {
      score: Number(score) || 0,
      id: typeof options.id !== "undefined" ? options.id : -1,
      time: elapsed
    };

    if (options.extra && typeof options.extra === "object") {
      for (var k in options.extra) {
        if (Object.prototype.hasOwnProperty.call(options.extra, k)) {
          infos[k] = options.extra[k];
        }
      }
    }
    return infos;
  }

  function buildRequestBody(score, options) {
    var infosObj = buildInfos(score, options);
    // Must be compact JSON (no spaces) to match platform encryption samples
    var infosJson = JSON.stringify(infosObj);
    return {
      infos: encryptPayload(infosJson),
      userhashvalue: SESSION.encryptedUserId,
      // plain debug copy never sent — kept local only
      _debugInfos: CONFIG.debug ? infosObj : undefined
    };
  }

  function postJson(url, body) {
    if (!global.fetch) {
      return Promise.reject(new Error("fetch API not available in this browser"));
    }

    var controller = null;
    var timeoutId = null;
    var fetchOpts = {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        infos: body.infos,
        userhashvalue: body.userhashvalue
      }),
      credentials: "omit"
    };

    // Abort after 15s so a hung network never blocks forever
    if (typeof global.AbortController === "function") {
      controller = new global.AbortController();
      fetchOpts.signal = controller.signal;
      timeoutId = global.setTimeout(function () {
        try { controller.abort(); } catch (e) {}
      }, 15000);
    }

    return fetch(url, fetchOpts)
      .then(function (res) {
        return res.text().then(function (text) {
          var data = text;
          try { data = JSON.parse(text); } catch (e) {}

          if (!res.ok) {
            var msg = "Score API failed: HTTP " + res.status;
            if (res.status === 429) {
              msg = "Score API rate limited (HTTP 429): Too many requests";
            } else if (res.status >= 500) {
              msg = "Score API server error (HTTP " + res.status + ")";
            }
            if (data && data.error) msg += " — " + data.error;
            if (data && data.message) msg += " — " + data.message;

            var err = new Error(msg);
            err.status = res.status;
            err.response = data;
            err.url = url;
            throw err;
          }

          log("Score API success", res.status, data);
          return { status: res.status, data: data, url: url };
        });
      })
      .catch(function (err) {
        // Normalize network / abort / CORS errors for debug logs
        if (err && err.name === "AbortError") {
          err = new Error("Score API timeout after 15s: " + url);
          err.status = 0;
          err.url = url;
        } else if (err && !err.status && err.message) {
          var netErr = new Error("Score API network error: " + err.message);
          netErr.status = 0;
          netErr.url = url;
          netErr.cause = err;
          err = netErr;
        }
        throw err;
      })
      .then(
        function (result) {
          if (timeoutId) global.clearTimeout(timeoutId);
          return result;
        },
        function (err) {
          if (timeoutId) global.clearTimeout(timeoutId);
          throw err;
        }
      );
  }

  function submitTournamentScore(score, options) {
    if (!SESSION.domain) init();
    if (!SESSION.tournamentId) {
      return Promise.reject(new Error("tournamentId missing from URL"));
    }
    if (!SESSION.encryptedUserId) {
      return Promise.reject(new Error("encryptedUserId / userId missing from URL"));
    }

    var body;
    try {
      body = buildRequestBody(score, options);
    } catch (encErr) {
      SESSION.lastError = String(encErr && encErr.message ? encErr.message : encErr);
      warn("Encryption failed before tournament submit", encErr);
      return Promise.reject(encErr);
    }

    var url = SESSION.domain + "/settournamentscore/" + encodeURIComponent(SESSION.tournamentId);
    log("POST tournament score", url, body._debugInfos);
    return postJson(url, body).then(function (result) {
      log("Tournament score OK", result);
      return result;
    }).catch(function (err) {
      SESSION.lastError = String(err && err.message ? err.message : err);
      warn("Tournament score failed", err);
      throw err;
    });
  }

  function submitGameScore(score, options) {
    if (!SESSION.domain) init();
    if (!SESSION.encryptedUserId) {
      return Promise.reject(new Error("encryptedUserId / userId missing from URL"));
    }

    var body;
    try {
      body = buildRequestBody(score, options);
    } catch (encErr) {
      SESSION.lastError = String(encErr && encErr.message ? encErr.message : encErr);
      warn("Encryption failed before game-score submit", encErr);
      return Promise.reject(encErr);
    }

    var url = SESSION.domain + "/setgamescore/";
    log("POST game score", url, body._debugInfos);
    return postJson(url, body).then(function (result) {
      log("Game score OK", result);
      return result;
    }).catch(function (err) {
      SESSION.lastError = String(err && err.message ? err.message : err);
      warn("Game score failed", err);
      throw err;
    });
  }

  /**
   * Main entry for all games.
   * Uses tournament API when tournamentId is present, otherwise game score API.
   * Never throws to the game loop — failures are logged and returned as { ok: false }.
   */
  function submitScore(score, options) {
    options = options || {};
    try {
      if (!SESSION.domain) init();

      // Local / desktop testing without platform URL — skip quietly
      if (!SESSION.encryptedUserId) {
        warn("submitScore skipped: no user id in URL (ok for local testing)");
        return Promise.resolve({ skipped: true, reason: "missing_user" });
      }

      if (!SESSION.tournamentId && !CONFIG.alsoSubmitGameScore) {
        // Platform confirmed game-end uses tournament API; without tournamentId we still
        // attempt /setgamescore/ as fallback so the call is visible in Network/debug.
        warn("submitScore: no tournamentId in URL — will try /setgamescore/ fallback");
      }

      if (!CONFIG.encryptionKey) {
        warn("submitScore skipped: encryptionKey not set yet");
        return Promise.resolve({ skipped: true, reason: "missing_key" });
      }

      var tasks = [];
      if (SESSION.tournamentId) {
        tasks.push(submitTournamentScore(score, options));
        if (CONFIG.alsoSubmitGameScore) tasks.push(submitGameScore(score, options));
      } else {
        tasks.push(submitGameScore(score, options));
      }

      return Promise.all(tasks)
        .then(function (results) {
          return { ok: true, results: results };
        })
        .catch(function (err) {
          SESSION.lastError = String(err && err.message ? err.message : err);
          warn("submitScore failed (game continues)", err);
          return {
            ok: false,
            error: SESSION.lastError,
            status: err && err.status,
            response: err && err.response,
            url: err && err.url
          };
        });
    } catch (syncErr) {
      SESSION.lastError = String(syncErr && syncErr.message ? syncErr.message : syncErr);
      warn("submitScore unexpected error (game continues)", syncErr);
      return Promise.resolve({ ok: false, error: SESSION.lastError });
    }
  }

  function setConfig(partial) {
    if (!partial) return CONFIG;
    for (var k in partial) {
      if (Object.prototype.hasOwnProperty.call(partial, k)) CONFIG[k] = partial[k];
    }
    return CONFIG;
  }

  function markPlayStart() {
    SESSION.playStartedAt = Date.now();
  }

  var api = {
    CONFIG: CONFIG,
    init: init,
    getContext: getContext,
    setConfig: setConfig,
    markPlayStart: markPlayStart,
    parseUrl: parseUrl,
    encryptPayload: encryptPayload,
    submitScore: submitScore,
    submitTournamentScore: submitTournamentScore,
    submitGameScore: submitGameScore
  };

  global.PlatformIntegration = api;

  // Auto-init on load so URL values are ready before game over
  if (global.document) {
    if (global.document.readyState === "loading") {
      global.document.addEventListener("DOMContentLoaded", function () { init(); });
    } else {
      init();
    }
  } else {
    init();
  }
})(typeof window !== "undefined" ? window : this);
