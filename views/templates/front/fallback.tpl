{**
 * Fallback for themes without the GDPR hook inside the contact form.
 *
 * @author    ModuleShops.com
 * @copyright ModuleShops.com
 * @license   https://opensource.org/licenses/AFL-3.0 Academic Free License 3.0 (AFL-3.0)
 *}
<template id="skc-fields">{$skc_fields nofilter}</template>
<script>
(function () {
  function run() {
    var tpl = document.getElementById('skc-fields');
    if (!tpl) { return; }
    var forms = document.querySelectorAll('form');
    for (var i = 0; i < forms.length; i++) {
      var f = forms[i];
      if (!f.querySelector('[name="submitMessage"]') || f.querySelector('[name="{$skc_token_field|escape:'javascript':'UTF-8'}"]')) { continue; }
      f.appendChild(document.importNode(tpl.content, true));
      var s = f.querySelector('.cf-turnstile + script');
      if (s) { var n = document.createElement('script'); n.src = s.src; n.async = true; document.head.appendChild(n); }
    }
  }
  if (document.readyState !== 'loading') { run(); } else { document.addEventListener('DOMContentLoaded', run); }
})();
</script>
