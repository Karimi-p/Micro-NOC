/* Micro-NOC dashboard behaviour: charts (uPlot) and confirmations. No inline scripts (CSP). */
(function () {
  "use strict";

  var css = getComputedStyle(document.documentElement);
  function v(name) { return css.getPropertyValue(name).trim(); }
  var C = {
    ink2: v("--ink-2"), ink3: v("--ink-3"), line: v("--line"),
    signal: v("--signal"), tx: v("--tx"), warn: v("--warn"), crit: v("--crit"), ok: v("--ok"), ack: v("--ack"),
  };

  function fmtBps(x) {
    if (x == null) return "–";
    var a = Math.abs(x);
    if (a >= 1e9) return (x / 1e9).toFixed(1) + " Gb/s";
    if (a >= 1e6) return (x / 1e6).toFixed(1) + " Mb/s";
    if (a >= 1e3) return (x / 1e3).toFixed(0) + " kb/s";
    return Math.round(x) + " b/s";
  }
  function fmtAxisBps(u, vals) { return vals.map(function (x) { return fmtBps(x).replace("/s", ""); }); }
  function fmtNum(suffix, digits) {
    return function (u, x) { return x == null ? "–" : x.toFixed(digits || 0) + suffix; };
  }

  function axis(extra) {
    return Object.assign({
      stroke: C.ink3, font: "11px Plex Sans, system-ui, sans-serif",
      grid: { stroke: C.line, width: 1 }, ticks: { stroke: C.line, width: 1, size: 4 },
    }, extra || {});
  }

  // Horizontal reference line drawn on the plot (capacity, thresholds).
  function refLine(value, scale, color, label) {
    return {
      hooks: {
        draw: [function (u) {
          if (value == null || isNaN(value)) return;
          var y = Math.round(u.valToPos(value, scale, true));
          if (y < u.bbox.top || y > u.bbox.top + u.bbox.height) return;
          var ctx = u.ctx;
          ctx.save();
          ctx.strokeStyle = color; ctx.lineWidth = 1 * devicePixelRatio;
          ctx.setLineDash([5 * devicePixelRatio, 4 * devicePixelRatio]);
          ctx.beginPath(); ctx.moveTo(u.bbox.left, y); ctx.lineTo(u.bbox.left + u.bbox.width, y); ctx.stroke();
          ctx.setLineDash([]);
          ctx.fillStyle = color; ctx.font = (11 * devicePixelRatio) + "px Plex Sans, system-ui, sans-serif";
          ctx.textAlign = "right";
          ctx.fillText(label, u.bbox.left + u.bbox.width - 4 * devicePixelRatio, y - 4 * devicePixelRatio);
          ctx.restore();
        }],
      },
    };
  }

  var builders = {
    traffic: function (el, d) {
      var cap = parseFloat(el.dataset.capacity);
      var thr = parseFloat(el.dataset.threshold);
      var plugins = [];
      if (!isNaN(cap)) {
        plugins.push(refLine(cap, "y", C.ink2, "Capacity " + fmtBps(cap)));
        if (!isNaN(thr)) plugins.push(refLine(cap * thr / 100, "y", C.warn, "Congestion " + thr + "%"));
      }
      var maxData = Math.max.apply(null, d.series.rx_bps.concat(d.series.tx_bps, [0]));
      return {
        data: [d.t, d.series.rx_bps, d.series.tx_bps],
        opts: {
          scales: { y: { range: function () { return [0, Math.max(maxData, isNaN(cap) ? 0 : cap) * 1.08 || 1]; } } },
          series: [
            {},
            { label: "In", stroke: C.signal, width: 1.5, fill: "rgba(106,168,245,0.12)", value: function (u, x) { return fmtBps(x); } },
            { label: "Out", stroke: C.tx, width: 1.5, value: function (u, x) { return fmtBps(x); } },
          ],
          axes: [axis(), axis({ values: fmtAxisBps, size: 64 })],
          plugins: plugins,
        },
      };
    },
    health: function (el, d) {
      return {
        data: [d.t, d.series.cpu_pct, d.series.memory_pct, d.series.temperature_c],
        opts: {
          scales: { pct: { range: [0, 100] }, temp: { range: [20, 100] } },
          series: [
            {},
            { label: "CPU", scale: "pct", stroke: C.signal, width: 1.5, value: fmtNum("%") },
            { label: "Memory", scale: "pct", stroke: C.tx, width: 1.5, value: fmtNum("%") },
            { label: "Temperature", scale: "temp", stroke: C.warn, width: 1.5, value: fmtNum(" °C") },
          ],
          axes: [
            axis(),
            axis({ scale: "pct", values: function (u, vals) { return vals.map(function (x) { return x + "%"; }); }, size: 48 }),
            axis({ scale: "temp", side: 1, grid: { show: false }, values: function (u, vals) { return vals.map(function (x) { return x + "°"; }); }, size: 44 }),
          ],
        },
      };
    },
    latency: function (el, d) {
      var thr = parseFloat(el.dataset.threshold);
      return {
        data: [d.t, d.series.rtt_ms, d.series.jitter_ms, d.series.loss_pct],
        opts: {
          scales: { ms: { range: function (u, min, max) { return [0, Math.max(max || 0, thr || 0) * 1.15 || 10]; } }, loss: { range: [0, 100] } },
          series: [
            {},
            { label: "Latency", scale: "ms", stroke: C.signal, width: 1.5, value: fmtNum(" ms"), spanGaps: false },
            { label: "Jitter", scale: "ms", stroke: C.tx, width: 1, value: fmtNum(" ms") },
            { label: "Loss", scale: "loss", stroke: C.crit, width: 1, fill: "rgba(240,96,90,0.15)", value: fmtNum("%"), paths: uPlot.paths.stepped({ align: 1 }) },
          ],
          axes: [
            axis(),
            axis({ scale: "ms", values: function (u, vals) { return vals.map(function (x) { return x + " ms"; }); }, size: 56 }),
            axis({ scale: "loss", side: 1, grid: { show: false }, values: function (u, vals) { return vals.map(function (x) { return x + "%"; }); }, size: 40 }),
          ],
          plugins: isNaN(thr) ? [] : [refLine(thr, "ms", C.warn, "Slow above " + thr + " ms")],
        },
      };
    },
  };

  function render(el) {
    if (el.dataset.ready || typeof uPlot === "undefined") return;
    el.dataset.ready = "1";
    fetch(el.dataset.src, { credentials: "same-origin", headers: { Accept: "application/json" } })
      .then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })
      .then(function (d) {
        if (!d.t.length) { el.innerHTML = '<p class="chart-empty">No samples yet for this period.</p>'; return; }
        var spec = builders[el.dataset.chart](el, d);
        var height = el.classList.contains("chart-tall") ? 300 : 200;
        var opts = Object.assign({
          width: el.clientWidth, height: height,
          cursor: { points: { size: 6 }, drag: { x: true, y: false } },
          legend: { live: true },
        }, spec.opts);
        var plot = new uPlot(opts, spec.data, el);
        new ResizeObserver(function () { plot.setSize({ width: el.clientWidth, height: height }); }).observe(el);
      })
      .catch(function (e) { el.innerHTML = '<p class="chart-empty">Could not load the chart: ' + e.message + "</p>"; });
  }

  function init(root) {
    (root || document).querySelectorAll("[data-chart]").forEach(render);
  }

  document.addEventListener("submit", function (ev) {
    var form = ev.target;
    if (form.dataset && form.dataset.confirm && !window.confirm(form.dataset.confirm)) ev.preventDefault();
  }, true);

  document.addEventListener("DOMContentLoaded", function () { init(); });
  document.addEventListener("htmx:afterSettle", function (ev) { init(ev.target); });
})();
