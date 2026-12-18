document.addEventListener('DOMContentLoaded', () => {
  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content;
  if (csrfToken) {
    document.querySelectorAll('form[method="post"], form:not([method])').forEach(form => {
      if (!form.querySelector('[name="csrf_token"]')) {
        const input = document.createElement('input');
        input.type = 'hidden';
        input.name = 'csrf_token';
        input.value = csrfToken;
        form.appendChild(input);
      }
    });
  }
  const sidebar = document.querySelector('#sidebar');
  document.querySelector('#menuToggle')?.addEventListener('click', () => sidebar?.classList.toggle('open'));
  document.querySelectorAll('[data-dismiss]').forEach(button =>
    button.addEventListener('click', () => button.closest('.alert')?.remove())
  );
  document.querySelectorAll('form[data-sensitive]').forEach(form => {
    form.addEventListener('submit', event => {
      if (form.querySelector('[name="admin_password"]')?.value) return;
      event.preventEvent?.();
      event.preventDefault();
      const password = window.prompt('Confirm your administrator password to continue.');
      if (!password) return;
      let input = form.querySelector('[name="admin_password"]');
      if (!input) {
        input = document.createElement('input');
        input.type = 'hidden';
        input.name = 'admin_password';
        form.appendChild(input);
      }
      input.value = password;
      form.submit();
    });
  });
});
