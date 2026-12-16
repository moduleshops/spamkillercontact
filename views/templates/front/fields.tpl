{**
 * Hidden anti-spam fields for the contact form.
 *
 * @author    ModuleShops.com
 * @copyright ModuleShops.com
 * @license   https://opensource.org/licenses/AFL-3.0 Academic Free License 3.0 (AFL-3.0)
 *}
<div class="skc-hp-wrap" aria-hidden="true" style="position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden">
  <label for="skc-{$skc_hp|escape:'html':'UTF-8'}">Website</label>
  <input type="text" id="skc-{$skc_hp|escape:'html':'UTF-8'}" name="{$skc_hp|escape:'html':'UTF-8'}" value="" autocomplete="off" tabindex="-1">
</div>
<input type="hidden" name="{$skc_token_field|escape:'html':'UTF-8'}" value="{$skc_token|escape:'html':'UTF-8'}">
{if $skc_turnstile_key}
  <div class="skc-turnstile cf-turnstile" data-sitekey="{$skc_turnstile_key|escape:'html':'UTF-8'}"></div>
  <script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
{/if}
