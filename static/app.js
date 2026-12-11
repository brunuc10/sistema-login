// Botão "Mostrar/Ocultar" da senha
document.querySelectorAll(".toggle-password").forEach((button) => {
  button.addEventListener("click", () => {
    const input = button.closest(".password-wrap").querySelector("input");
    const showing = input.type === "text";
    input.type = showing ? "password" : "text";
    button.textContent = showing ? "Mostrar" : "Ocultar";
    button.setAttribute("aria-label", showing ? "Mostrar senha" : "Ocultar senha");
  });
});

// Avisa na hora se a confirmação de senha não conferir
const password = document.querySelector('input[name="password"]');
const confirm = document.querySelector('input[name="confirm_password"]');
if (password && confirm) {
  const check = () =>
    confirm.setCustomValidity(
      confirm.value && confirm.value !== password.value
        ? "As senhas não conferem."
        : ""
    );
  password.addEventListener("input", check);
  confirm.addEventListener("input", check);
}

