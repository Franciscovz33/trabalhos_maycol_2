document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("[data-toggle-password]").forEach(button => {
    button.addEventListener("click", () => {
      const field = document.getElementById(button.dataset.togglePassword);
      if (!field) return;
      const showing = field.type === "text";
      field.type = showing ? "password" : "text";
      button.setAttribute("aria-label", showing ? "Exibir senha" : "Ocultar senha");
      button.textContent = showing ? "◉" : "◎";
    });
  });

  const password = document.querySelector('input[type="password"]');
  const warning = document.getElementById("caps-warning");
  if (password && warning) {
    const updateCaps = event => {
      let active = false;
      if (event && typeof event.getModifierState === "function") {
        active = event.getModifierState("CapsLock");
      } else if (event && event.key === "CapsLock") {
        active = true;
      }
      warning.classList.toggle("visible", active);
    };
    ["keydown", "keyup", "focus"].forEach(name => password.addEventListener(name, updateCaps));
    password.addEventListener("blur", () => warning.classList.remove("visible"));
    password.addEventListener("keydown", event => {
      if (event.key === "CapsLock") {
        requestAnimationFrame(() => warning.classList.toggle("visible", event.getModifierState("CapsLock")));
      }
    });
    password.addEventListener("keyup", event => {
      warning.classList.toggle("visible", event.getModifierState("CapsLock"));
    });
    // No focus, Caps Lock não é consultável de forma padronizada sem evento de teclado.
    // O aviso aparece imediatamente após o primeiro evento que informa o estado real.
  }
});
