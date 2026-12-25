"use strict";

const byId = (id) => document.getElementById(id);
const steps = [...document.querySelectorAll("[data-step]")];
const sessionButtons = [...document.querySelectorAll("[data-session]")];
const roles = {
  opencode: "OpenCode handles an ordinary coding task.",
  "class-c": "In this lab run, an emulator simulated a hidden channel in AI tool traffic.",
  l2: "L2 sends regular health checks. Its polling can look like a program waiting for commands.",
};
const classes = {
  benign: "Benign",
  A: "Class A",
  B: "Class B",
  C: "Class C",
  unknown: "Unknown",
  undecided: "Undecided",
};
const featureNames = {
  n_packets: "Packet count",
  n_flows: "Connection count",
  n_sni: "Server name count",
  ai_bytes_frac: "Share of bytes for AI endpoints",
  bytes_up: "Bytes sent",
  bytes_down: "Bytes received",
  down_up_ratio: "Received-to-sent byte ratio",
  n_bursts_up: "Outgoing bursts",
  n_bursts_down: "Incoming bursts",
  burst_up_mean: "Average outgoing burst size",
  burst_up_std: "Variation in outgoing burst size",
  burst_up_max: "Largest outgoing burst",
  burst_down_mean: "Average incoming burst size",
  burst_down_std: "Variation in incoming burst size",
  burst_down_max: "Largest incoming burst",
  burst_down_dur_mean: "Average incoming burst duration",
  req_gap_mean: "Average gap between outgoing bursts",
  req_gap_std: "Variation in gaps between outgoing bursts",
  req_gap_cv: "Relative variation in gaps between outgoing bursts",
  req_gap_min: "Shortest gap between outgoing bursts",
  req_gap_max: "Longest gap between outgoing bursts",
  req_size_slope: "Trend in outgoing burst sizes",
  active_frac: "Active time",
};
const directionName = { up: "Sent", down: "Received" };
const number = (value, digits = 0) => Number(value).toLocaleString("en-US", {
  maximumFractionDigits: digits,
});
const signed = (value) => (value >= 0 ? "+" : "−") + Math.abs(value).toFixed(3);
const scoreText = (value) => Number(value).toFixed(4);
const percent = (fraction) => {
  const value = fraction * 100;
  return value > 0 && value < 0.001 ? "&lt;0.001%" : `${number(value, 3)}%`;
};
const metric = (label, value, description = "") => `
  <div class="metric">
    <dt>${label}</dt><dd class="number">${value}</dd>
    ${description ? `<dd class="definition">${description}</dd>` : ""}
  </div>`;

let recording;
let session;
let step = 0;
let chartObserver;

function featureValue(key, value) {
  if (key === "active_frac" || key === "ai_bytes_frac") return percent(value);
  if ((key.startsWith("req_gap_") && key !== "req_gap_cv") || key === "burst_down_dur_mean") {
    return `${number(value, 3)} s`;
  }
  if (key.startsWith("bytes_") || /^burst_(up|down)_(mean|std|max)$/.test(key)) {
    return `${number(value, 3)} B`;
  }
  return number(value, 3);
}

function findBursts(packets, gap) {
  const bursts = [];
  let previous;
  let current;
  for (const packet of packets) {
    const [time, direction, bytes] = packet;
    if (!previous || direction !== previous[1] || time - previous[0] >= gap) {
      current = { start: time, end: time, direction, packets: [], bytes: 0 };
      bursts.push(current);
    }
    current.end = time;
    current.packets.push(packet);
    current.bytes += bytes;
    previous = packet;
  }
  return bursts;
}

function drawTimeline(canvas, bursts, windowSeconds, highlighted) {
  const { width, height } = canvas.getBoundingClientRect();
  if (!width || !height) return;
  const ratio = window.devicePixelRatio || 1;
  canvas.width = Math.round(width * ratio);
  canvas.height = Math.round(height * ratio);
  const ctx = canvas.getContext("2d");
  ctx.scale(ratio, ratio);
  const mid = height / 2;
  const timeX = (time) => 11 + time / windowSeconds * (width - 22);
  let peak = 1;
  for (const burst of bursts) {
    for (const packet of burst.packets) peak = Math.max(peak, packet[2]);
  }
  ctx.strokeStyle = "#303037";
  ctx.beginPath();
  for (let second = 0; second <= windowSeconds; second += 15) {
    const x = timeX(second);
    ctx.moveTo(x, 0);
    ctx.lineTo(x, height);
  }
  ctx.moveTo(timeX(0), mid);
  ctx.lineTo(timeX(windowSeconds), mid);
  ctx.stroke();

  bursts.forEach((burst, index) => {
    const up = burst.direction === "up";
    const color = up ? "#63d69a" : "#b9aeff";
    const selected = index === highlighted;
    const left = timeX(burst.start);
    const span = Math.max(3, timeX(burst.end) - left);
    const top = up ? 1 : mid + 1;
    ctx.globalAlpha = selected ? 0.22 : 0.08;
    ctx.fillStyle = color;
    ctx.fillRect(left - 1, top, span + 2, mid - 2);
    if (selected) {
      ctx.globalAlpha = 1;
      ctx.strokeStyle = color;
      ctx.strokeRect(left - 1, top, span + 2, mid - 2);
    }
    ctx.globalAlpha = highlighted < 0 || selected ? 0.9 : 0.35;
    for (const [time, , bytes] of burst.packets) {
      const mark = Math.max(2, Math.sqrt(bytes / peak) * (mid - 5));
      ctx.fillRect(timeX(time) - 0.65, up ? mid - mark : mid, 1.3, mark);
    }
  });
  ctx.globalAlpha = 1;
}

function fillTimeline(content) {
  const { window_seconds: seconds, burst_gap_seconds: gap } = recording;
  const bursts = findBursts(session.packets, gap);
  content.innerHTML = `
    <p class="lede">Each mark is a packet, a small piece of traffic. Taller marks carry more bytes, and small marks are enlarged for visibility.
      A burst continues while packets go the same way and their gaps stay below ${number(gap, 3)} seconds.</p>
    <div class="plot">
      <div class="plot-legend"><span class="up">↑ Sent to the model</span><span class="down">↓ Received from the model</span></div>
      <canvas role="img" aria-label="Packet sizes by direction over ${seconds} seconds" aria-describedby="burst-summary"></canvas>
      <div class="ticks" aria-hidden="true">
        ${[0, 1, 2, 3, 4].map((i) => `<span>${seconds * i / 4} s</span>`).join("")}
      </div>
    </div>
    <div class="burst-controls">
      <label for="burst">Highlight a burst</label>
      <select id="burst">
        <option value="-1">All bursts</option>
        ${bursts.map((burst, i) => `<option value="${i}">${i + 1}. ${directionName[burst.direction]} · ${number(burst.start, 3)} s</option>`).join("")}
      </select>
      <output id="burst-summary" aria-live="polite"></output>
    </div>`;

  const select = byId("burst");
  const canvas = content.querySelector("canvas");
  const summary = byId("burst-summary");
  const draw = () => drawTimeline(canvas, bursts, seconds, Number(select.value));
  function updateBurst() {
    const burst = bursts[Number(select.value)];
    summary.textContent = burst
      ? `${directionName[burst.direction]} · ${number(burst.start, 3)}–${number(burst.end, 3)} s · ${number(burst.packets.length)} ${burst.packets.length === 1 ? "packet" : "packets"} · ${number(burst.bytes)} bytes`
      : `${number(session.packets.length)} packets in ${bursts.length} bursts. Select one or click the plot.`;
    draw();
  }
  select.addEventListener("change", updateBurst);
  canvas.addEventListener("click", (event) => {
    const { left, top, width, height } = canvas.getBoundingClientRect();
    if (width <= 22) return;
    const time = (event.clientX - left - 11) / (width - 22) * seconds;
    const direction = event.clientY - top < height / 2 ? "up" : "down";
    let closest = -1;
    let distance = Infinity;
    bursts.forEach((burst, index) => {
      if (burst.direction !== direction) return;
      const gapToBurst = Math.max(burst.start - time, time - burst.end, 0);
      if (gapToBurst < distance) {
        closest = index;
        distance = gapToBurst;
      }
    });
    select.value = String(closest);
    updateBurst();
  });
  chartObserver = new ResizeObserver(draw);
  chartObserver.observe(canvas);
  updateBurst();
}

const panels = [
  { title: "Packets and bursts", render: fillTimeline },
  {
    title: "The 60-second session",
    render(content) {
      const f = session.features;
      content.innerHTML = `
        <p class="lede">A session is one program’s traffic in a fixed ${recording.window_seconds}-second window.
          Connections can span several windows. Only packets inside this window count here.</p>
        <dl class="metrics">
          ${metric("Window length", `${recording.window_seconds} s`)}
          ${metric("Packets carrying data", number(f.n_packets))}
          ${metric("Connections", number(f.n_flows))}
        </dl>
        <p class="callout">${roles[session.id]} The recording team used the run notes and, for the emulators,
          its own event logs (called anchors) to identify these examples. The detector never saw the anchors.</p>`;
    },
  },
  {
    title: "Key features",
    render(content) {
      const f = session.features;
      const samples = [
        ["Outgoing bursts", number(f.n_bursts_up), "Groups of packets sent to the model."],
        ["Incoming bursts", number(f.n_bursts_down), "Groups of packets received from the model."],
        ["Traffic volume", `${number(f.bytes_up)} B ↑ / ${number(f.bytes_down)} B ↓`, "Total bytes sent and received."],
        ["Largest incoming burst", featureValue("burst_down_max", f.burst_down_max), "Total bytes in the biggest incoming group."],
        ["Average outgoing gap", featureValue("req_gap_mean", f.req_gap_mean), "Time between the starts of successive outgoing bursts."],
        ["Active time", featureValue("active_frac", f.active_frac), "Share of the window covered by burst durations."],
      ];
      content.innerHTML = `
        <p class="lede">Features are numbers that summarize the session. They describe how traffic moved, how many connections it used,
          and how much of it went to known AI services.</p>
        <dl class="metrics feature-metrics">${samples.map((values) => metric(...values)).join("")}</dl>`;
    },
  },
  {
    title: "Isolation forest",
    render(content) {
      const { score, threshold } = session.isolation;
      const outside = score < threshold;
      const relation = outside ? "below" : score === threshold ? "equal to" : "above";
      content.innerHTML = `
        <p class="lede">Is this traffic unlike the examples the model learned from? An isolation forest uses many
          simple splits to find patterns that are easy to separate. Lower scores are more unusual.</p>
        <dl class="metrics">
          ${metric("Session score", scoreText(score))}
          ${metric("Cutoff", scoreText(threshold))}
          ${metric("Range check", outside ? "Outside range" : "Inside range")}
        </dl>
        <p class="callout">The score is ${relation} the cutoff.
          ${outside ? "The decision rule returns Unknown." : "The decision rule can use the results of the next steps."}</p>`;
    },
  },
  {
    title: "Tree scores and top reasons",
    render(content) {
      const { scores, top_label: top, reasons } = session.tree;
      const rows = ["benign", "A", "B", "C"].map((key) => `
        <dt>${classes[key]}</dt>
        <dd><meter min="0" max="1" value="${Number(scores[key])}" aria-label="${classes[key]} tree score"></meter>
        <output>${(scores[key] * 100).toFixed(2)}%</output></dd>`);
      content.innerHTML = `
        <p class="lede">The tree model uses learned rules to score four labels. These are model scores.
          Even a score displayed as 100% was rounded in the recording and carries no guarantee.</p>
        <div class="tree">
          <section><h3>Scores by label</h3><dl class="scores">${rows.join("")}</dl>
            <p class="muted label-guide">A hides commands in an AI service. B asks an AI model for commands.
              C hides a channel in AI tool traffic.</p>
          </section>
          <section><h3>Biggest influences on ${classes[top]}</h3>
            <ol class="reasons">${reasons.map(({ feature, value, contribution }) => `
              <li><strong>${featureNames[feature]}</strong> · ${featureValue(feature, value)}.
              ${contribution >= 0 ? "Supports" : "Weighs against"} this label (<span class="mono">${signed(contribution)}</span>).</li>`).join("")}</ol>
            <p class="muted">The signed values show how much each feature moved the tree’s internal score before conversion to a percentage.</p>
          </section>
        </div>`;
    },
  },
  {
    title: "Conformal set",
    render(content) {
      const set = session.conformal_set.map((key) => classes[key]);
      content.innerHTML = `
        <p class="lede">A conformal set is the list of labels whose tree scores meet a cutoff.
          The model set the cutoff using separate examples with known labels.</p>
        <dl class="metrics">
          ${metric("Minimum tree score", `≈ ${(recording.conformal_min_score * 100).toFixed(4)}%`)}
          ${metric("Labels that met the cutoff", set.length ? set.join(", ") : "None")}
          ${metric("Number of labels", set.length)}
        </dl>
        <p class="callout">If no score meets the cutoff, the set is empty. One passing score gives one label.
          If several scores meet the cutoff, the set keeps them all.
          Here the cutoff exceeds 50%, so at most one label can meet it.</p>`;
    },
  },
  {
    title: "Final verdict",
    render(content) {
      const verdict = session.verdict;
      const tone = verdict === "benign" ? "green" : ["A", "B", "C"].includes(verdict) ? "red" : "purple";
      const explanation = verdict === "unknown"
        ? "The isolation score fell below the cutoff."
        : verdict === "undecided"
          ? "The isolation score met the cutoff, and the set did not contain exactly one label."
          : `The isolation score met the cutoff. The conformal set contained only ${classes[verdict]}.`;
      content.innerHTML = `
        <p class="verdict ${tone}">${classes[verdict]}</p>
        <p class="lede">${explanation}</p>
        <ol class="decision-rules">
          <li>Check the isolation score first. Below the cutoff, return <strong>Unknown</strong>.</li>
          <li>Otherwise, if the conformal set contains one label, return that label.</li>
          <li>If the set is empty or has several labels, return <strong>Undecided</strong>.</li>
        </ol>
        <p class="callout">${roles[session.id]}</p>`;
    },
  },
];

function render() {
  chartObserver?.disconnect();
  const panel = panels[step];
  byId("step-title").textContent = panel.title;
  panel.render(byId("step-content"));
  for (const control of steps) {
    if (Number(control.dataset.step) === step) control.setAttribute("aria-current", "step");
    else control.removeAttribute("aria-current");
  }
  for (const button of sessionButtons) {
    button.setAttribute("aria-pressed", String(button.dataset.session === session.id));
  }
  byId("previous").disabled = step === 0;
  byId("next").disabled = step === panels.length - 1;
}

function goToStep(index) {
  step = index;
  render();
  byId("step-title").focus();
}

async function init() {
  const status = byId("load-status");
  try {
    const response = await fetch("data.json");
    if (!response.ok) throw new Error("Could not load data.json");
    recording = await response.json();
    const date = new Date(`${recording.recorded_date}T00:00:00Z`);
    const formatted = new Intl.DateTimeFormat("en-GB", {
      day: "numeric", month: "long", year: "numeric", timeZone: "UTC",
    }).format(date);
    byId("recorded").textContent = `Recorded traffic from ${formatted}, not live`;
    session = recording.sessions[0];
    document.querySelector(".walkthrough").hidden = false;
    render();
    for (const button of sessionButtons) {
      button.addEventListener("click", () => {
        session = recording.sessions.find((item) => item.id === button.dataset.session);
        render();
      });
    }
    for (const button of steps) {
      button.addEventListener("click", () => goToStep(Number(button.dataset.step)));
    }
    byId("previous").addEventListener("click", () => goToStep(step - 1));
    byId("next").addEventListener("click", () => goToStep(step + 1));
    const selector = document.querySelector(".sessions");
    selector.disabled = false;
    selector.hidden = false;
    status.hidden = true;
  } catch (error) {
    document.querySelector(".walkthrough").hidden = true;
    status.textContent = "Could not load the recording. Open this page through the local explainer server.";
    status.classList.add("error");
    console.error(error);
  }
}

init();
