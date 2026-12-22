// Light or dark. This file runs before the page is drawn, so the chosen theme is there from the first frame.
// The choice is kept in the browser; without one, the setting of the computer decides.
(function () {
  var KEY = "mars-theme";
  function saved() {
    try {
      return localStorage.getItem(KEY);
    } catch (e) {
      return null; // storage is switched off: follow the computer
    }
  }
  function apply(theme) {
    document.documentElement.dataset.theme = theme;
  }
  var choice = saved();
  apply(choice === "dark" || choice === "light" ? choice : window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  window.marsTheme = {
    current: function () {
      return document.documentElement.dataset.theme;
    },
    set: function (theme) {
      apply(theme);
      try {
        localStorage.setItem(KEY, theme);
      } catch (e) {}
    },
  };
})();
