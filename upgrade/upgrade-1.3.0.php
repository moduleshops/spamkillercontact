<?php
/**
 * 1.3.0: account sign-up protection (gibberish names, e-mail patterns, honeypot, time trap, rate limit).
 *
 * @author    ModuleShops.com
 * @copyright ModuleShops.com
 * @license   https://opensource.org/licenses/AFL-3.0 Academic Free License 3.0 (AFL-3.0)
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

function upgrade_module_1_3_0($module)
{
    $db = Db::getInstance();
    $table = _DB_PREFIX_ . 'skc_log';
    $has = $db->executeS('SHOW COLUMNS FROM `' . $table . '` LIKE "form"');
    if (!$has) {
        $db->execute('ALTER TABLE `' . $table . '` ADD `form` VARCHAR(16) NOT NULL DEFAULT "contact" AFTER `email`');
    }
    $module->registerHooks();
    $module->installDefaults();

    return true;
}
