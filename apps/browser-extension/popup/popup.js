const lockedView = document.getElementById("lockedView");
const unlockedView = document.getElementById("unlockedView");
const unlockBtn = document.getElementById("unlockBtn");
const lockBtn = document.getElementById("lockBtn");
const syncBtn = document.getElementById("syncBtn");
const masterPw = document.getElementById("masterPw");
const unlockError = document.getElementById("unlockError");
const itemsList = document.getElementById("itemsList");
const emptyMsg = document.getElementById("emptyMsg");

function sendMessage(message) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(message, (response) => {
      resolve(response);
    });
  });
}

async function checkStatus() {
  const res = await sendMessage({ type: "STATUS" });
  if (res.unlocked) {
    showUnlocked();
    await refreshItems();
  } else {
    showLocked();
  }
}

function showLocked() {
  lockedView.classList.remove("hidden");
  unlockedView.classList.add("hidden");
  masterPw.value = "";
  unlockError.textContent = "";
}

function showUnlocked() {
  lockedView.classList.add("hidden");
  unlockedView.classList.remove("hidden");
}

async function refreshItems() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.url) return;

  const origin = new URL(tab.url).origin;
  const res = await sendMessage({ type: "LIST_FOR_ORIGIN", origin });
  itemsList.innerHTML = "";

  if (res.items?.length) {
    emptyMsg.classList.add("hidden");
    for (const item of res.items) {
      const div = document.createElement("div");
      div.className = "item-row";
      div.innerHTML = `
        <div class="item-info">
          <span class="item-title">${item.title}</span>
          <span class="item-meta">${item.kind} · ${(item.urls || []).join(", ")}</span>
        </div>
        <button class="btn secondary" data-fill='${JSON.stringify(item).replace(/'/g, "'")}' style="padding:6px 10px;font-size:0.75rem">Preencher</button>
      `;
      div.querySelector("[data-fill]").onclick = async () => {
        const itemData = JSON.parse(div.querySelector("[data-fill]").dataset.fill);
        const credRes = await sendMessage({ type: "GET_CREDENTIALS", itemId: itemData.id });
        if (credRes.credentials) {
          await sendMessage({ type: "FILL_CREDENTIALS", credentials: credRes.credentials });
          window.close();
        }
      };
      itemsList.appendChild(div);
    }
  } else {
    emptyMsg.classList.remove("hidden");
  }
}

unlockBtn.onclick = async () => {
  const pw = masterPw.value;
  if (!pw) return;
  unlockBtn.disabled = true;
  unlockBtn.textContent = "Desbloqueando...";
  unlockError.textContent = "";

  try {
    await sendMessage({ type: "UNLOCK", masterPassword: pw });
    showUnlocked();
    await refreshItems();
  } catch (e) {
    unlockError.textContent = e.message || "Erro ao desbloquear";
  } finally {
    unlockBtn.disabled = false;
    unlockBtn.textContent = "Desbloquear";
  }
};

lockBtn.onclick = async () => {
  await sendMessage({ type: "LOCK" });
  showLocked();
};

syncBtn.onclick = async () => {
  syncBtn.disabled = true;
  syncBtn.textContent = "Sincronizando...";
  try {
    await sendMessage({ type: "SYNC_PULL" });
    await sendMessage({ type: "SYNC_PUSH" });
    await refreshItems();
  } catch (e) {
    console.error("Sync error", e);
  } finally {
    syncBtn.disabled = false;
    syncBtn.textContent = "Sincronizar";
  }
};

masterPw.addEventListener("keydown", (e) => {
  if (e.key === "Enter") unlockBtn.click();
});

// Initialize
checkStatus();