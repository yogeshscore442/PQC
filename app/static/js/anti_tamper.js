/**
 * QUANT Runtime Anti-Tampering & Anti-Debugging Guard
 * - Freezes sensitive security transport configuration objects.
 * - Neutralizes console.log/debug sinks in production obfuscated mode.
 * - Lightweight non-blocking DevTools / debugger probe to deter live runtime tampering.
 */
(() => {
    try {
        if (window.QuantRepositories && window.QuantRepositories.DEFAULT_CONFIG) {
            Object.freeze(window.QuantRepositories.DEFAULT_CONFIG);
        }
        if (window.__QUANT_REPO_CONFIG__) {
            Object.freeze(window.__QUANT_REPO_CONFIG__);
        }
    } catch (_) { }

    const isHardened = Boolean(
        window.__QUANT_REPO_CONFIG__ && window.__QUANT_REPO_CONFIG__.OBFUSCATED_ASSETS
    );
    if (!isHardened) return;

    try {
        const noop = function () {};
        if (typeof console !== 'undefined') {
            console.log = noop;
            console.debug = noop;
            console.info = noop;
        }
    } catch (_) { }

    let devtoolsAlertShown = false;
    function detectRuntimeInspection() {
        try {
            const wDiff = Math.abs((window.outerWidth || 0) - (window.innerWidth || 0));
            const hDiff = Math.abs((window.outerHeight || 0) - (window.innerHeight || 0));
            const docked = wDiff > 180 || hDiff > 210;

            const t0 = performance.now();
            // Timing delta probe without halting UI unless active debugger intercepts execution
            const fn = new Function('return 1;');
            fn();
            const dt = performance.now() - t0;

            if ((docked || dt > 120) && !devtoolsAlertShown) {
                devtoolsAlertShown = true;
                document.documentElement.setAttribute('data-tamper-guard', 'active');
            }
        } catch (_) { }
    }

    setInterval(detectRuntimeInspection, 4000);
})();
