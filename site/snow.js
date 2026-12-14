(() => {
  const STORAGE_KEY = "snow";
  const FLAKE_COUNT = 90;
  const toggle = document.querySelector("#snow-toggle");
  const canvas = document.querySelector("#snow");
  if (!toggle || !canvas) return;

  const context = canvas.getContext("2d");
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
  let flakes = [];
  let frame = null;

  function newFlake(anywhere) {
    return {
      x: Math.random() * canvas.width,
      y: anywhere ? Math.random() * canvas.height : -5,
      radius: 1 + Math.random() * 2.2,
      speed: 0.4 + Math.random() * 0.9,
      drift: Math.random() * Math.PI * 2,
    };
  }

  function resize() {
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
  }

  function draw() {
    context.clearRect(0, 0, canvas.width, canvas.height);
    context.fillStyle = "rgb(245 240 229 / 80%)";
    for (const flake of flakes) {
      flake.y += flake.speed;
      flake.drift += 0.01;
      flake.x += Math.sin(flake.drift) * 0.4;
      if (flake.y > canvas.height + 5) Object.assign(flake, newFlake(false));
      context.beginPath();
      context.arc(flake.x, flake.y, flake.radius, 0, Math.PI * 2);
      context.fill();
    }
    frame = requestAnimationFrame(draw);
  }

  function start() {
    if (frame !== null) return;
    resize();
    flakes = Array.from({ length: FLAKE_COUNT }, () => newFlake(true));
    frame = requestAnimationFrame(draw);
  }

  function stop() {
    if (frame !== null) cancelAnimationFrame(frame);
    frame = null;
    context.clearRect(0, 0, canvas.width, canvas.height);
  }

  function setSnow(on, remember) {
    toggle.setAttribute("aria-pressed", String(on));
    toggle.textContent = on ? "Snow: on" : "Snow: off";
    canvas.hidden = !on;
    if (on) start();
    else stop();
    if (remember) localStorage.setItem(STORAGE_KEY, on ? "on" : "off");
  }

  const saved = localStorage.getItem(STORAGE_KEY);
  setSnow(saved ? saved === "on" : !reducedMotion.matches, false);

  toggle.addEventListener("click", () => setSnow(toggle.getAttribute("aria-pressed") !== "true", true));
  window.addEventListener("resize", () => {
    if (frame !== null) resize();
  });
  document.addEventListener("visibilitychange", () => {
    if (toggle.getAttribute("aria-pressed") !== "true") return;
    if (document.hidden) {
      cancelAnimationFrame(frame);
      frame = null;
    } else {
      start();
    }
  });
})();
