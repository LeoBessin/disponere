(function () {
  const loading = document.getElementById('panel-loading');
  const enabledPanel = document.getElementById('panel-enabled');
  const disabledPanel = document.getElementById('panel-disabled');
  const wrapSetting = document.getElementById('wrap-setting');

  function show(panel) {
    [loading, enabledPanel, disabledPanel].forEach((p) => p.classList.add('hidden'));
    panel.classList.remove('hidden');
  }

  function refreshStatus() {
    chrome.extension.isAllowedFileSchemeAccess((allowed) => {
      show(allowed ? enabledPanel : disabledPanel);
    });
  }

  chrome.storage.local.get({ wrapEnabled: true }, (stored) => {
    wrapSetting.checked = stored.wrapEnabled;
  });

  wrapSetting.addEventListener('change', () => {
    chrome.storage.local.set({ wrapEnabled: wrapSetting.checked });
  });

  document.getElementById('open-settings').addEventListener('click', () => {
    chrome.tabs.create({ url: `chrome://extensions/?id=${chrome.runtime.id}` });
  });

  document.getElementById('recheck-enabled').addEventListener('click', refreshStatus);
  document.getElementById('recheck-disabled').addEventListener('click', refreshStatus);

  refreshStatus();
})();
