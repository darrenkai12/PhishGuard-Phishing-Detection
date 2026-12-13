/* ==========================================================================
   PhishGuard Global Dark / Light Mode Controller
   Persists theme in localStorage under 'phishguard_theme'.
   ========================================================================== */
(function () {
    'use strict';

    var STORAGE_KEY = 'phishguard_theme';

    function getTheme() {
        try {
            return localStorage.getItem(STORAGE_KEY) === 'light' ? 'light' : 'dark';
        } catch (e) {
            return 'dark';
        }
    }

    function updateButtons(isLight) {
        var btns = document.querySelectorAll('#theme-toggle-btn, [data-theme-toggle]');
        btns.forEach(function (btn) {
            btn.setAttribute('aria-label', isLight ? 'Switch to Dark Mode' : 'Switch to Light Mode');
            var label = btn.querySelector('#theme-toggle-label, [data-theme-label]');
            if (label) {
                label.textContent = isLight ? 'Dark Mode' : 'Light Mode';
            }
        });
    }

    function applyTheme(theme) {
        var isLight = theme === 'light';
        document.body.classList.toggle('light-mode', isLight);
        updateButtons(isLight);

        /* Sync any active Chart.js instances on Dashboards / Evaluation */
        if (window.Chart && Chart.instances) {
            var tickColor = isLight ? '#334155' : '#94a3b8';
            var gridColor = isLight ? 'rgba(148, 163, 184, 0.25)' : 'rgba(148, 163, 184, 0.10)';
            var legendColor = isLight ? '#1e293b' : '#cbd5e1';
            Object.keys(Chart.instances).forEach(function (key) {
                var chart = Chart.instances[key];
                if (!chart || !chart.options) return;
                if (chart.options.plugins && chart.options.plugins.legend && chart.options.plugins.legend.labels) {
                    chart.options.plugins.legend.labels.color = legendColor;
                }
                if (chart.options.scales) {
                    Object.keys(chart.options.scales).forEach(function (axis) {
                        var s = chart.options.scales[axis];
                        if (s.ticks) s.ticks.color = tickColor;
                        if (s.grid) s.grid.color = gridColor;
                    });
                }
                chart.update('none');
            });
        }

        try {
            window.dispatchEvent(new CustomEvent('phishguard:themechange', {
                detail: { theme: theme, isLight: isLight }
            }));
        } catch (e) {}
    }

    function init() {
        applyTheme(getTheme());
        var btns = document.querySelectorAll('#theme-toggle-btn, [data-theme-toggle]');
        btns.forEach(function (btn) {
            if (btn.dataset.themeBound === '1') return;
            btn.dataset.themeBound = '1';
            btn.addEventListener('click', function () {
                var nextTheme = document.body.classList.contains('light-mode') ? 'dark' : 'light';
                try {
                    localStorage.setItem(STORAGE_KEY, nextTheme);
                } catch (e) {}
                applyTheme(nextTheme);
            });
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
}());
