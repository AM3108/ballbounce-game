/**
 * Shows the CrazyRunner playable when a Ball Bounce run starts.
 * Close, the 20 second lock, the one minute demo, and PLAY NOW
 * live in the CrazyRunner wrapper.
 */
(function (global) {
  "use strict";

  var PLAYABLE_SRC = "https://am3108.github.io/crazyrunner-playable/playable.html";
  var PLAY_LAYOUT = "Game";
  var POLL_MS = 200;

  var shown = false;
  var root = null;

  function runtime() {
    try {
      return typeof global.cr_getC2Runtime === "function" ? global.cr_getC2Runtime() : null;
    } catch (e) {
      return null;
    }
  }

  function suspend(paused) {
    if (typeof global.cr_setSuspended === "function") {
      global.cr_setSuspended(paused);
    }
  }

  function closeAd() {
    if (root && root.parentNode) root.parentNode.removeChild(root);
    root = null;
    suspend(false);
  }

  function showAd() {
    if (shown) return;
    shown = true;
    suspend(true);

    root = global.document.createElement("div");
    root.id = "ad-shell";
    root.setAttribute("style", "position:fixed;inset:0;z-index:100000;background:#111;");

    var frame = global.document.createElement("iframe");
    frame.src = PLAYABLE_SRC;
    frame.title = "Crazy Runner";
    frame.setAttribute("allow", "autoplay");
    frame.setAttribute("style", "width:100%;height:100%;border:0;background:#111;");
    root.appendChild(frame);
    global.document.body.appendChild(root);
  }

  global.addEventListener("message", function (event) {
    var data = event.data;
    if (!data || data.source !== "crazyrunner-playable" || data.type !== "close") return;
    closeAd();
  });

  function tick() {
    if (shown) return;
    var rt = runtime();
    if (!rt || rt.isloading) return;
    var name = rt.running_layout && rt.running_layout.name;
    if (name === PLAY_LAYOUT) showAd();
  }

  global.setInterval(tick, POLL_MS);
})(window);
