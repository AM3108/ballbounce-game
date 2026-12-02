/**
 * Keeps Ball Bounce's latest run score and shares it after game over.
 * Network calls live in platform-integration.js (same file as Ben 10).
 *
 * Game over is the moment the Construct 2 layout leaves "Game"
 * (the project switches to Menu after the ball falls).
 */
(function (global) {
  "use strict";

  var GAME_LAYOUT = "Game";
  var STORAGE_KEY = "BallBounce_latestScore";
  var POLL_MS = 200;

  var inGame = false;
  var submitted = false;
  var runScore = 0;

  function readStored() {
    try {
      var n = Number(global.localStorage && global.localStorage.getItem(STORAGE_KEY));
      return isFinite(n) ? n : 0;
    } catch (e) {
      return 0;
    }
  }

  function keep(score) {
    global.latestGameScore = score;
    try {
      if (global.localStorage) {
        global.localStorage.setItem(STORAGE_KEY, String(score));
      }
    } catch (e) {}
  }

  global.latestGameScore = readStored();

  function runtime() {
    try {
      return typeof global.cr_getC2Runtime === "function" ? global.cr_getC2Runtime() : null;
    } catch (e) {
      return null;
    }
  }

  function layoutName(rt) {
    return (rt.running_layout && rt.running_layout.name) || "";
  }

  function globalNumber(rt, name) {
    var vars = rt.all_global_vars || [];
    var i;
    for (i = 0; i < vars.length; i++) {
      if (vars[i].name === name) {
        var value = Number(vars[i].getValue());
        return isFinite(value) ? value : 0;
      }
    }
    return 0;
  }

  function share(score) {
    var api = global.PlatformIntegration;
    if (!api || typeof api.submitScore !== "function") {
      if (global.console) {
        global.console.warn("[BallBounce] score kept locally; network script missing", score);
      }
      return;
    }
    if (global.console) {
      global.console.log("[BallBounce] sharing score after game over", score);
    }
    api.submitScore(score);
  }

  function onEnterGame() {
    inGame = true;
    submitted = false;
    runScore = 0;
    if (global.PlatformIntegration && typeof global.PlatformIntegration.markPlayStart === "function") {
      global.PlatformIntegration.markPlayStart();
    }
  }

  function onGameOver(rt) {
    var finalScore = globalNumber(rt, "score");
    if (finalScore > runScore) runScore = finalScore;
    keep(runScore);
    submitted = true;
    inGame = false;
    share(runScore);
  }

  function tick() {
    var rt = runtime();
    if (!rt || rt.isloading) return;

    var layout = layoutName(rt);
    if (layout === GAME_LAYOUT) {
      if (!inGame) onEnterGame();
      var score = globalNumber(rt, "score");
      if (score !== runScore) {
        runScore = score;
        global.latestGameScore = runScore;
        if (runScore > 0) keep(runScore);
      }
      return;
    }

    if (inGame && !submitted) onGameOver(rt);
  }

  global.setInterval(tick, POLL_MS);
})(window);
