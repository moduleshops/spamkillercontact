<?php
/**
 * 1.1.0: fields inside the PS 8/9 contact form, time trap, counted rate limit, no custom hooks.
 *
 * @author    ModuleShops.com
 * @copyright ModuleShops.com
 * @license   https://opensource.org/licenses/AFL-3.0 Academic Free License 3.0 (AFL-3.0)
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

function upgrade_module_1_1_0($module)
{
    foreach (['displayFooter', 'displayContactForm', 'actionContactFormSubmitBefore', 'actionDispatcherBefore'] as $hook) {
        $module->unregisterHook($hook);
    }
    $module->registerHooks();
    $module->installDefaults();
    Db::getInstance()->execute('ALTER TABLE `' . _DB_PREFIX_ . 'skc_log` CONVERT TO CHARACTER SET utf8mb4');

    return true;
}
