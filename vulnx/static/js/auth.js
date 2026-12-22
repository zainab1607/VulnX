document.querySelectorAll('[data-toggle-password]').forEach((button) => {
    button.addEventListener('click', () => {
        const input = document.getElementById(button.dataset.togglePassword);
        const visible = input.type === 'password';
        input.type = visible ? 'text' : 'password';
        button.textContent = visible ? 'Hide' : 'Show';
        button.setAttribute('aria-pressed', String(visible));
    });
});

document.querySelectorAll('.auth-form').forEach((form) => {
    const confirmation = form.querySelector('#confirm-password');
    const password = form.querySelector('#password');
    const validateConfirmation = () => {
        if (confirmation) {
            confirmation.setCustomValidity(confirmation.value === password.value ? '' : 'Passwords must match.');
        }
    };
    form.addEventListener('input', () => {
        validateConfirmation();
        form.querySelector('.form-result').hidden = true;
    });
    form.addEventListener('submit', (event) => event.preventDefault());
    form.querySelector('[data-check-form]').addEventListener('click', () => {
        validateConfirmation();
        form.classList.add('show-validation');
        if (form.checkValidity()) {
            form.querySelector('.form-result').hidden = false;
        } else {
            form.querySelector(':invalid')?.focus();
        }
    });
});
