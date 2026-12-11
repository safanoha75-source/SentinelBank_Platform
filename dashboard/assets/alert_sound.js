/* ============================================================================
   SentinelBank - Zero-Stutter Audio, Voice Synthesis & Hang-Free Mic (v9.1)
   Fixes:
     1. Stops TTS & mutes siren automatically while Mic is listening (no echo loop!).
     2. Toggleable Mic (click again to stop) + automatic 8-second safety timeout.
     3. Uses Dash native `dash_clientside.set_props` -> `store-voice-transcript`
        so voice commands trigger FastAPI immediately without fragile DOM hacks.
   ============================================================================ */
window.SentinelAudio = (function () {
  let ctx = null;
  let unlocked = false;
  let lastSirenAt = 0;
  let lastProcessedNonce = null;
  let chatbotSpeakingUntil = 0;
  let micActive = false;
  let speechQueue = [];
  let speakingNow = false;
  const SIREN_COOLDOWN_MS = 12000;

  function ensureContext() {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (!AudioCtx) return null;
    if (!ctx) ctx = new AudioCtx();
    if (ctx.state === "suspended") ctx.resume().catch(() => {});
    return ctx;
  }

  function unlockOnce() {
    if (unlocked) return;
    ensureContext();
    unlocked = true;
  }
  document.addEventListener("click", unlockOnce, { passive: true });
  document.addEventListener("keydown", unlockOnce, { passive: true });

  function playTone(freqStart, freqEnd, startOffset, duration, type, gainPeak) {
    if (micActive) return;
    const ac = ensureContext();
    if (!ac) return;
    const now = ac.currentTime + startOffset;
    const osc = ac.createOscillator();
    const gain = ac.createGain();
    osc.type = type || "sawtooth";
    osc.frequency.setValueAtTime(freqStart, now);
    if (freqEnd && freqEnd !== freqStart) {
      osc.frequency.linearRampToValueAtTime(freqEnd, now + duration);
    }
    gain.gain.setValueAtTime(0.001, now);
    gain.gain.linearRampToValueAtTime(gainPeak || 0.20, now + 0.03);
    gain.gain.exponentialRampToValueAtTime(0.001, now + duration);
    osc.connect(gain);
    gain.connect(ac.destination);
    osc.start(now);
    osc.stop(now + duration + 0.02);
  }

  function pickVoice() {
    if (!("speechSynthesis" in window)) return null;
    const voices = window.speechSynthesis.getVoices() || [];
    return (
      voices.find((v) => /en-US/i.test(v.lang) && /(Aria|Guy|Zira|David|Google US)/i.test(v.name)) ||
      voices.find((v) => /en/i.test(v.lang)) ||
      null
    );
  }

  function splitIntoShortChunks(text) {
    const clean = String(text || "").replace(/\s+/g, " ").trim();
    if (!clean) return [];
    const sentences = clean.match(/[^.!?]+[.!?]?/g) || [clean];
    const chunks = [];
    for (let s of sentences) {
      s = s.trim();
      if (!s) continue;
      if (s.length <= 130) {
        chunks.push(s);
      } else {
        const words = s.split(" ");
        let buf = "";
        for (const w of words) {
          if ((buf + " " + w).trim().length > 125) {
            if (buf) chunks.push(buf.trim());
            buf = w;
          } else {
            buf = (buf + " " + w).trim();
          }
        }
        if (buf) chunks.push(buf.trim());
      }
    }
    return chunks.slice(0, 4);
  }

  function pumpSpeechQueue() {
    if (micActive || !("speechSynthesis" in window) || speakingNow || speechQueue.length === 0) return;
    speakingNow = true;
    const nextText = speechQueue.shift();
    const utter = new SpeechSynthesisUtterance(nextText);
    const chosen = pickVoice();
    if (chosen) utter.voice = chosen;
    utter.lang = "en-US";
    utter.rate = 1.05;
    utter.pitch = 0.98;
    utter.volume = 0.92;
    utter.onend = function () {
      speakingNow = false;
      setTimeout(pumpSpeechQueue, 60);
    };
    utter.onerror = function () {
      speakingNow = false;
      setTimeout(pumpSpeechQueue, 60);
    };
    try {
      window.speechSynthesis.speak(utter);
    } catch (e) {
      speakingNow = false;
    }
  }

  function stopSpeaking() {
    speechQueue = [];
    speakingNow = false;
    chatbotSpeakingUntil = 0;
    try {
      if ("speechSynthesis" in window) window.speechSynthesis.cancel();
    } catch (e) {}
  }

  function speakSmooth(text, isChatbot) {
    if (micActive || !text || !("speechSynthesis" in window)) return;
    stopSpeaking();
    speechQueue = splitIntoShortChunks(text);
    if (isChatbot) chatbotSpeakingUntil = Date.now() + 9000;
    setTimeout(pumpSpeechQueue, 80);
  }

  function playSirenThenBlocked(voiceMsg) {
    if (micActive) return;
    for (let i = 0; i < 2; i++) {
      const base = i * 0.44;
      playTone(680, 1240, base, 0.20, "sawtooth", 0.20);
      playTone(1240, 680, base + 0.21, 0.20, "sawtooth", 0.18);
    }
    playTone(523.25, 523.25, 0.96, 0.14, "triangle", 0.18);
    playTone(659.25, 659.25, 1.10, 0.14, "triangle", 0.18);
    playTone(783.99, 783.99, 1.24, 0.24, "triangle", 0.20);
    if (voiceMsg && Date.now() > chatbotSpeakingUntil) {
      setTimeout(() => speakSmooth(voiceMsg, false), 460);
    }
  }

  function playCriticalSiren(voiceMsg) {
    if (micActive) return;
    for (let i = 0; i < 3; i++) {
      const base = i * 0.46;
      playTone(620, 1220, base, 0.21, "sawtooth", 0.20);
      playTone(1220, 620, base + 0.22, 0.21, "sawtooth", 0.18);
    }
    if (voiceMsg && Date.now() > chatbotSpeakingUntil) {
      setTimeout(() => speakSmooth(voiceMsg, false), 420);
    }
  }

  function playBlockedChime(voiceMsg) {
    if (micActive) return;
    playTone(523.25, 523.25, 0.0, 0.12, "triangle", 0.20);
    playTone(659.25, 659.25, 0.12, 0.12, "triangle", 0.20);
    playTone(1046.5, 1046.5, 0.24, 0.25, "triangle", 0.22);
    if (voiceMsg) setTimeout(() => speakSmooth(voiceMsg, true), 150);
  }

  return {
    stopSpeaking: stopSpeaking,
    setMicActive: function (flag) {
      micActive = Boolean(flag);
      if (micActive) stopSpeaking();
    },
    trigger: function (signal) {
      if (!signal || !signal.kind || signal.enabled === false) return "muted";
      if (signal.nonce && signal.nonce === lastProcessedNonce) return "dup-ignored";
      if (signal.nonce) lastProcessedNonce = signal.nonce;

      const kind = signal.kind;
      const msg = signal.voice || "";
      const nowMs = Date.now();

      if (kind === "STOP_SPEAKING") {
        stopSpeaking();
        return "stopped";
      }
      if (micActive) return "suppressed-while-mic-listening";

      if (kind === "CHATBOT_SPEAK") {
        playTone(460.0, 680.0, 0.0, 0.08, "sine", 0.07);
        if (msg) speakSmooth(msg, true);
        return "chatbot-spoke";
      }
      const isSiren = (kind === "CRITICAL_SIREN_URGENT" || kind === "CRITICAL_SIREN" || kind === "CRITICAL_SIREN_THEN_BLOCKED");
      if (isSiren && !signal.force && (nowMs - lastSirenAt) < SIREN_COOLDOWN_MS) {
        return "cooldown-suppressed";
      }
      if (isSiren) lastSirenAt = nowMs;

      if (kind === "CRITICAL_SIREN_URGENT" || kind === "CRITICAL_SIREN") {
        playCriticalSiren(msg);
      } else if (kind === "CRITICAL_SIREN_THEN_BLOCKED") {
        playSirenThenBlocked(msg);
      } else if (kind === "CONTAINED_CHIME") {
        playBlockedChime(msg);
      }
      return "played:" + kind;
    },
  };
})();

window.SentinelMic = (function () {
  let activeRec = null;
  let startTimer = null;
  let silenceTimer = null;
  let stopTimer = null;
  let latestPreview = "";

  function setMicUI(listening, hintText) {
    const btn = document.getElementById("btn-chat-mic");
    const inp = document.getElementById("chat-input");
    if (btn) {
      btn.textContent = listening ? "Stop Mic" : "Mic";
      if (listening) {
        btn.classList.remove("btn-outline-warning");
        btn.classList.add("btn-danger");
      } else {
        btn.classList.remove("btn-danger");
        btn.classList.add("btn-outline-warning");
      }
    }
    if (inp && hintText) {
      inp.placeholder = hintText;
    }
  }

  function clearTimers() {
    if (startTimer)   { clearTimeout(startTimer);   startTimer = null; }
    if (silenceTimer) { clearTimeout(silenceTimer); silenceTimer = null; }
    if (stopTimer)    { clearTimeout(stopTimer);    stopTimer = null; }
  }

  function cleanup(keepHint) {
    clearTimers();
    activeRec = null;
    latestPreview = "";
    if (window.SentinelAudio) window.SentinelAudio.setMicActive(false);
    if (!keepHint) {
      setMicUI(false, "Ask about any model, metric, live attack, or command...");
    }
  }

  function dispatchTranscriptToDash(text) {
    const clean = String(text || "").trim();
    if (!clean) return;
    if (window.dash_clientside && typeof window.dash_clientside.set_props === "function") {
      window.dash_clientside.set_props("store-voice-transcript", {
        data: { text: clean, nonce: Date.now() },
      });
      return;
    }
    const inp = document.getElementById("chat-input");
    if (inp) {
      const proto = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value");
      if (proto && proto.set) proto.set.call(inp, clean);
      else inp.value = clean;
      inp.dispatchEvent(new Event("input", { bubbles: true }));
      setTimeout(() => {
        const sendBtn = document.getElementById("btn-chat-send");
        if (sendBtn) sendBtn.click();
      }, 150);
    }
  }

  return {
    toggleListening: function () {
      const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
      if (!SpeechRec) {
        setMicUI(false, "Voice Mic requires Chrome or Edge on localhost.");
        return "mic-unsupported";
      }

      // Clicking Stop Mic commits whatever was already heard and aborts cleanly (zero hang)
      if (activeRec || startTimer) {
        const recToStop = activeRec;
        const pending = latestPreview.trim();
        cleanup(false);
        if (recToStop) {
          try { recToStop.abort(); } catch (e) {}
        }
        if (pending) dispatchTranscriptToDash(pending);
        return "mic-stopped-by-user";
      }

      // Silence bot voice & sirens FIRST, then wait 160ms so Windows audio driver releases cleanly
      if (window.SentinelAudio) window.SentinelAudio.setMicActive(true);

      const rec = new SpeechRec();
      activeRec = rec;
      rec.lang = "en-US";
      rec.continuous = false;
      rec.interimResults = true;
      rec.maxAlternatives = 1;

      let finalTranscript = "";
      let delivered = false;
      latestPreview = "";

      function commitAndClose(text) {
        if (delivered) return;
        const clean = String(text || "").trim();
        delivered = true;
        cleanup(false);
        try { rec.abort(); } catch (e) {}
        if (clean) dispatchTranscriptToDash(clean);
      }

      setMicUI(true, "Listening... Speak clearly now");

      rec.onresult = function (event) {
        if (activeRec !== rec) return;
        let interim = "";
        for (let i = event.resultIndex; i < event.results.length; i++) {
          const piece = event.results[i][0].transcript;
          if (event.results[i].isFinal) finalTranscript += piece + " ";
          else interim += piece;
        }
        const preview = (finalTranscript + interim).trim();
        if (preview) {
          latestPreview = preview;
          setMicUI(true, "Heard: " + preview);
          // Fast auto-commit 1.4s after user finishes speaking (prevents Chrome cloud hang)
          if (silenceTimer) clearTimeout(silenceTimer);
          silenceTimer = setTimeout(function () {
            if (activeRec === rec && !delivered && latestPreview.trim()) {
              commitAndClose(latestPreview);
            }
          }, 1400);
        }
        if (finalTranscript.trim() && !delivered) {
          commitAndClose(finalTranscript);
        }
      };

      rec.onerror = function (ev) {
        if (activeRec !== rec) return;
        const err = (ev && ev.error) ? ev.error : "unknown";
        const pending = latestPreview.trim();
        if (err === "aborted") return;
        if (pending && !delivered) {
          commitAndClose(pending);
          return;
        }
        cleanup(true);
        if (err === "not-allowed") {
          setMicUI(false, "Mic blocked! Allow microphone permission in browser bar.");
        } else if (err === "no-speech") {
          setMicUI(false, "No speech detected. Click Mic and speak closer.");
        } else {
          setMicUI(false, "Mic stopped (" + err + "). Type or click Mic again.");
        }
      };

      rec.onend = function () {
        if (activeRec !== rec) return;
        const leftover = (finalTranscript || latestPreview).trim();
        if (leftover && !delivered) {
          commitAndClose(leftover);
        } else {
          cleanup(false);
        }
      };

      // Hard 7.5-second safety cap with instant abort (never waits on slow stop())
      stopTimer = setTimeout(function () {
        if (activeRec === rec && !delivered) {
          commitAndClose(finalTranscript || latestPreview);
        }
      }, 7500);

      startTimer = setTimeout(function () {
        startTimer = null;
        if (activeRec !== rec) return;
        try {
          rec.start();
        } catch (e) {
          cleanup(false);
        }
      }, 160);

      return "listening:" + Date.now();
    },
  };
})();

window.dash_clientside = Object.assign({}, window.dash_clientside, {
  sentinelAudio: {
    playSignal: function (signal, soundEnabled) {
      if (!signal || !signal.kind) return window.dash_clientside.no_update;
      if (signal.kind === "STOP_SPEAKING") {
        if (window.SentinelAudio) window.SentinelAudio.stopSpeaking();
        return "stopped:" + Date.now();
      }
      if (soundEnabled === false) return "muted";
      if (window.SentinelAudio) return window.SentinelAudio.trigger(signal);
      return "no-audio";
    },
    startMic: function (nClicks) {
      if (!nClicks) return window.dash_clientside.no_update;
      if (window.SentinelMic) return window.SentinelMic.toggleListening();
      return "no-mic";
    },
  },
});

// Auto-scroll chat messages to bottom smoothly
(function () {
  const observer = new MutationObserver(function () {
    const box = document.getElementById("chat-messages-box");
    if (box) box.scrollTop = box.scrollHeight;
  });
  function attach() {
    const box = document.getElementById("chat-messages-box");
    if (box) {
      observer.observe(box, { childList: true, subtree: true });
      box.scrollTop = box.scrollHeight;
    } else {
      setTimeout(attach, 500);
    }
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", attach);
  else attach();
})();
