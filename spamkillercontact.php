<?php
/**
 * Spam Killer Contact Protection – free anti-spam for the PrestaShop contact form (PS 1.7, 8, 9):
 * honeypot, time trap with a signed token, rate limit, URL / script / keyword / domain filters
 * and optional Cloudflare Turnstile.
 *
 * NOTICE OF LICENSE
 * This source file is subject to the Academic Free License 3.0 (AFL-3.0)
 * that is bundled with this package in the file LICENSE.md.
 * It is also available at https://opensource.org/licenses/AFL-3.0
 *
 * @author    ModuleShops.com <info@moduleshops.com>
 * @copyright ModuleShops.com
 * @license   https://opensource.org/licenses/AFL-3.0 Academic Free License 3.0 (AFL-3.0)
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

require_once __DIR__ . '/classes/ModuleShopsPromo.php';

class SpamKillerContact extends Module
{
    const CFG_ENABLED = 'SKC_ENABLED';
    const CFG_HONEYPOT = 'SKC_HONEYPOT';
    const CFG_MIN_SECONDS = 'SKC_MIN_SECONDS';
    const CFG_REQUIRE_TOKEN = 'SKC_REQUIRE_TOKEN';
    const CFG_RATE_WINDOW = 'SKC_RATE_WINDOW';
    const CFG_RATE_LIMIT = 'SKC_RATE_LIMIT';
    const CFG_BLOCK_URLS = 'SKC_BLOCK_URLS';
    const CFG_BLOCK_SCRIPTS = 'SKC_BLOCK_SCRIPTS';
    const CFG_KEYWORDS = 'SKC_KEYWORDS';
    const CFG_DOMAINS = 'SKC_DOMAINS';
    const CFG_TURNSTILE_ENABLED = 'SKC_TURNSTILE_ENABLED';
    const CFG_TURNSTILE_SITEKEY = 'SKC_TURNSTILE_SITEKEY';
    const CFG_TURNSTILE_SECRET = 'SKC_TURNSTILE_SECRET';

    const TOKEN_FIELD = 'skc_t';
    const TOKEN_MAX_AGE = 86400;
    const LOG_KEEP_DAYS = 30;

    public function __construct()
    {
        $this->name = 'spamkillercontact';
        $this->tab = 'front_office_features';
        $this->version = '1.2.0';
        $this->author = 'ModuleShops.com';
        $this->need_instance = 0;
        $this->bootstrap = true;
        $this->ps_versions_compliancy = ['min' => '1.7.0.0', 'max' => _PS_VERSION_];
        parent::__construct();
        $this->displayName = $this->l('Spam Killer Contact Protection');
        $this->description = $this->l('Stops contact form spam without annoying customers: honeypot, time trap, rate limit, link, script, keyword and e-mail domain filters, optional Cloudflare Turnstile.');
    }

    /* ------------------------------------------------------------- install */

    public function install()
    {
        return parent::install()
            && $this->installDb()
            && $this->installDefaults()
            && $this->registerHooks();
    }

    public function uninstall()
    {
        foreach ($this->configKeys() as $key) {
            Configuration::deleteByName($key);
        }
        Db::getInstance()->execute('DROP TABLE IF EXISTS `' . _DB_PREFIX_ . 'skc_log`');

        return parent::uninstall();
    }

    public function registerHooks()
    {
        foreach (['displayHeader', 'displayGDPRConsent', 'displayBeforeBodyClosingTag', 'actionFrontControllerSetMedia'] as $hook) {
            $this->registerHook($hook);
        }

        return true;
    }

    public function installDb()
    {
        return (bool) Db::getInstance()->execute('CREATE TABLE IF NOT EXISTS `' . _DB_PREFIX_ . 'skc_log` (
            `id_skc_log` INT UNSIGNED NOT NULL AUTO_INCREMENT,
            `ip` VARCHAR(64) NOT NULL,
            `email` VARCHAR(255) NULL,
            `reason` VARCHAR(255) NOT NULL,
            `message_sample` TEXT NULL,
            `user_agent` VARCHAR(255) NULL,
            `date_add` DATETIME NOT NULL,
            PRIMARY KEY (`id_skc_log`),
            KEY `ip_date` (`ip`, `date_add`)
        ) ENGINE=' . _MYSQL_ENGINE_ . ' DEFAULT CHARSET=utf8mb4;');
    }

    public function installDefaults()
    {
        $defaults = [
            self::CFG_ENABLED => 1,
            self::CFG_HONEYPOT => 'skc_company_url',
            self::CFG_MIN_SECONDS => 4,
            self::CFG_REQUIRE_TOKEN => 1,
            self::CFG_RATE_WINDOW => 600,
            self::CFG_RATE_LIMIT => 3,
            self::CFG_BLOCK_URLS => 1,
            self::CFG_BLOCK_SCRIPTS => 1,
            self::CFG_KEYWORDS => "casino\ncrypto\nbitcoin\nforex\nviagra\ncialis\nloan\nporn\njackpot\nearn $\nbacklinks\nguest post\ntelegram\nwhatsapp",
            self::CFG_DOMAINS => "yopmail.com\nmailinator.com\nguerrillamail.com\n10minutemail.com\ntemp-mail.org\ntrashmail.com\nnotletters.com\nnotlettersmail.com",
            self::CFG_TURNSTILE_ENABLED => 0,
            self::CFG_TURNSTILE_SITEKEY => '',
            self::CFG_TURNSTILE_SECRET => '',
        ];
        foreach ($defaults as $k => $v) {
            if (Configuration::get($k) === false) {
                Configuration::updateValue($k, $v);
            }
        }

        return true;
    }

    protected function configKeys()
    {
        return [
            self::CFG_ENABLED, self::CFG_HONEYPOT, self::CFG_MIN_SECONDS, self::CFG_REQUIRE_TOKEN,
            self::CFG_RATE_WINDOW, self::CFG_RATE_LIMIT, self::CFG_BLOCK_URLS, self::CFG_BLOCK_SCRIPTS,
            self::CFG_KEYWORDS, self::CFG_DOMAINS,
            self::CFG_TURNSTILE_ENABLED, self::CFG_TURNSTILE_SITEKEY, self::CFG_TURNSTILE_SECRET,
        ];
    }

    /* --------------------------------------------------------------- front */

    protected function active()
    {
        return (bool) Configuration::get(self::CFG_ENABLED);
    }

    protected function isContactPage()
    {
        $c = $this->context->controller;

        return $c && isset($c->php_self) && $c->php_self === 'contact';
    }

    protected function contactModuleId()
    {
        foreach (['contactform', 'ps_contactform'] as $name) {
            if ($id = (int) Module::getModuleIdByName($name)) {
                return $id;
            }
        }

        return 0;
    }

    protected function hpName()
    {
        $name = preg_replace('/[^a-zA-Z0-9_]/', '', (string) Configuration::get(self::CFG_HONEYPOT));

        return $name !== '' ? $name : 'skc_company_url';
    }

    /** Signed time stamp: proves the form was loaded from the shop and when. */
    protected function makeToken()
    {
        $ts = time();

        return $ts . '.' . Tools::substr(hash_hmac('sha256', 'skc|' . $ts, _COOKIE_KEY_), 0, 20);
    }

    /** @return string empty when valid, otherwise the block reason */
    protected function checkToken($token)
    {
        if (!preg_match('/^(\d{10})\.([a-f0-9]{20})$/', (string) $token, $m)) {
            return (int) Configuration::get(self::CFG_REQUIRE_TOKEN) ? 'token_missing' : '';
        }
        $expected = Tools::substr(hash_hmac('sha256', 'skc|' . $m[1], _COOKIE_KEY_), 0, 20);
        if (!hash_equals($expected, $m[2])) {
            return 'token_invalid';
        }
        $age = time() - (int) $m[1];
        if ($age < max(0, (int) Configuration::get(self::CFG_MIN_SECONDS))) {
            return 'too_fast';
        }
        if ($age > self::TOKEN_MAX_AGE) {
            return 'token_expired';
        }

        return '';
    }

    protected function renderFields()
    {
        $turnstile = (int) Configuration::get(self::CFG_TURNSTILE_ENABLED) && Configuration::get(self::CFG_TURNSTILE_SITEKEY);
        $this->context->smarty->assign([
            'skc_hp' => $this->hpName(),
            'skc_token_field' => self::TOKEN_FIELD,
            'skc_token' => $this->makeToken(),
            'skc_turnstile_key' => $turnstile ? (string) Configuration::get(self::CFG_TURNSTILE_SITEKEY) : '',
        ]);

        return $this->display(__FILE__, 'views/templates/front/fields.tpl');
    }

    public function hookDisplayHeader()
    {
        if (!$this->active() || !$this->isContactPage()) {
            return '';
        }
        $this->context->controller->registerStylesheet('skc-css', 'modules/' . $this->name . '/views/css/front.css', ['media' => 'all', 'priority' => 150]);

        return '';
    }

    /** PS 8/9 contact form: the GDPR hook is printed inside the form. */
    public function hookDisplayGDPRConsent($params)
    {
        if (!$this->active() || !$this->isContactPage()) {
            return '';
        }
        $id = $this->contactModuleId();
        if (!$id || !isset($params['id_module']) || (int) $params['id_module'] !== $id) {
            return '';
        }

        return $this->renderFields();
    }

    /** Fallback for themes without the GDPR hook: a template the JS copies into the contact form. */
    public function hookDisplayBeforeBodyClosingTag()
    {
        if (!$this->active() || !$this->isContactPage()) {
            return '';
        }
        $this->context->smarty->assign([
            'skc_fields' => $this->renderFields(),
            'skc_token_field' => self::TOKEN_FIELD,
        ]);

        return $this->display(__FILE__, 'views/templates/front/fallback.tpl');
    }

    /**
     * The contact form sends the message while the page is rendered; we check the request before.
     * On failure the submit flag is removed, so nothing is saved or mailed, and an error is shown.
     */
    public function hookActionFrontControllerSetMedia()
    {
        if (!$this->active() || !$this->isContactPage() || !Tools::isSubmit('submitMessage')) {
            return;
        }
        $email = trim((string) Tools::getValue('from', Tools::getValue('email', '')));
        $message = (string) Tools::getValue('message', '');
        $reason = $this->detectSpam($email, $message);
        $this->log($reason ?: 'ok', $email, $message);
        if ($reason === '') {
            return;
        }
        unset($_POST['submitMessage'], $_GET['submitMessage'], $_REQUEST['submitMessage']);
        $this->context->controller->errors[] = $this->l('Your message could not be sent. Please wait a moment and try again, or write to us by e-mail.');
    }

    /** @return string empty when the request looks fine, otherwise the reason */
    public function detectSpam($email, $message)
    {
        if (trim((string) Tools::getValue($this->hpName())) !== '') {
            return 'honeypot';
        }
        if ($r = $this->checkToken(Tools::getValue(self::TOKEN_FIELD))) {
            return $r;
        }
        if ($this->isRateLimited()) {
            return 'rate_limit';
        }
        if ($this->isBlockedDomain($email)) {
            return 'blocked_email_domain';
        }
        if ((int) Configuration::get(self::CFG_BLOCK_URLS) && preg_match('~https?://|www\.|\[url|<a\s|\.(?:ru|cn|top|xyz|click|shop)/~i', $message)) {
            return 'url_in_message';
        }
        if ((int) Configuration::get(self::CFG_BLOCK_SCRIPTS) && $this->foreignScriptShare($message) > 0.3) {
            return 'foreign_script';
        }
        if ($this->hasBlockedKeyword($message . ' ' . $email)) {
            return 'blocked_keyword';
        }
        if ((int) Configuration::get(self::CFG_TURNSTILE_ENABLED) && Configuration::get(self::CFG_TURNSTILE_SECRET) && !$this->verifyTurnstile()) {
            return 'turnstile_failed';
        }

        return '';
    }

    /** Share of letters in Cyrillic, CJK, Arabic, Hebrew, Thai or Devanagari script. */
    protected function foreignScriptShare($text)
    {
        $letters = preg_match_all('/\p{L}/u', (string) $text);
        if (!$letters) {
            return 0;
        }
        $foreign = preg_match_all('/[\p{Cyrillic}\p{Han}\p{Hiragana}\p{Katakana}\p{Hangul}\p{Arabic}\p{Hebrew}\p{Thai}\p{Devanagari}]/u', (string) $text);

        return $foreign / $letters;
    }

    protected function isRateLimited()
    {
        $window = max(30, (int) Configuration::get(self::CFG_RATE_WINDOW));
        $limit = max(1, (int) Configuration::get(self::CFG_RATE_LIMIT));
        $count = (int) Db::getInstance()->getValue('SELECT COUNT(*) FROM `' . _DB_PREFIX_ . 'skc_log`
            WHERE `ip` = "' . pSQL($this->ip()) . '" AND `date_add` > DATE_SUB(NOW(), INTERVAL ' . (int) $window . ' SECOND)');

        return $count >= $limit;
    }

    protected function isBlockedDomain($email)
    {
        if (strpos($email, '@') === false) {
            return false;
        }
        $domain = Tools::strtolower(substr(strrchr($email, '@'), 1));
        foreach ($this->lines(Configuration::get(self::CFG_DOMAINS)) as $bad) {
            $bad = Tools::strtolower($bad);
            if ($domain === $bad || substr($domain, -strlen('.' . $bad)) === '.' . $bad) {
                return true;
            }
        }

        return false;
    }

    protected function hasBlockedKeyword($text)
    {
        $text = Tools::strtolower((string) $text);
        foreach ($this->lines(Configuration::get(self::CFG_KEYWORDS)) as $kw) {
            $kw = Tools::strtolower($kw);
            if ($kw === '') {
                continue;
            }
            // whole words for plain keywords, substring for phrases with spaces or symbols
            $hit = preg_match('/^[\p{L}\p{N}]+$/u', $kw)
                ? preg_match('/(?<![\p{L}\p{N}])' . preg_quote($kw, '/') . '(?![\p{L}\p{N}])/u', $text)
                : strpos($text, $kw) !== false;
            if ($hit) {
                return true;
            }
        }

        return false;
    }

    protected function lines($value)
    {
        $out = [];
        foreach (preg_split('/\r\n|\r|\n/', (string) $value) as $item) {
            $item = trim($item);
            if ($item !== '') {
                $out[] = $item;
            }
        }

        return $out;
    }

    protected function verifyTurnstile()
    {
        $token = (string) Tools::getValue('cf-turnstile-response');
        if ($token === '') {
            return false;
        }
        $data = http_build_query([
            'secret' => trim((string) Configuration::get(self::CFG_TURNSTILE_SECRET)),
            'response' => $token,
            'remoteip' => $this->ip(),
        ]);
        $ctx = stream_context_create(['http' => [
            'method' => 'POST',
            'header' => "Content-type: application/x-www-form-urlencoded\r\n",
            'content' => $data,
            'timeout' => 5,
        ]]);
        $res = @Tools::file_get_contents('https://challenges.cloudflare.com/turnstile/v0/siteverify', false, $ctx);
        $json = $res ? json_decode($res, true) : null;

        return !empty($json['success']);
    }

    protected function log($reason, $email, $message)
    {
        $db = Db::getInstance();
        $db->insert('skc_log', [
            'ip' => pSQL($this->ip()),
            'email' => pSQL(Tools::substr((string) $email, 0, 255)),
            'reason' => pSQL(Tools::substr((string) $reason, 0, 255)),
            'message_sample' => pSQL(Tools::substr((string) $message, 0, 500)),
            'user_agent' => pSQL(Tools::substr(isset($_SERVER['HTTP_USER_AGENT']) ? (string) $_SERVER['HTTP_USER_AGENT'] : '', 0, 255)),
            'date_add' => date('Y-m-d H:i:s'),
        ]);
        if (mt_rand(1, 50) === 1) {
            $db->execute('DELETE FROM `' . _DB_PREFIX_ . 'skc_log` WHERE `date_add` < DATE_SUB(NOW(), INTERVAL ' . self::LOG_KEEP_DAYS . ' DAY)');
        }
    }

    protected function ip()
    {
        return (string) Tools::getRemoteAddr();
    }

    /* --------------------------------------------------------------- admin */

    public function getContent()
    {
        $out = '';
        if (Tools::isSubmit('submitSkcSave')) {
            foreach ($this->configKeys() as $key) {
                Configuration::updateValue($key, trim((string) Tools::getValue($key)));
            }
            $out .= $this->displayConfirmation($this->l('Settings saved.'));
        }
        if (Tools::isSubmit('submitSkcClear')) {
            Db::getInstance()->execute('TRUNCATE TABLE `' . _DB_PREFIX_ . 'skc_log`');
            $out .= $this->displayConfirmation($this->l('Logs cleared.'));
        }

        return $out . $this->renderStats() . $this->renderForm() . $this->renderLogs()
            . ModuleShopsPromo::render($this->name, $this->context->language->iso_code);
    }

    protected function renderStats()
    {
        $p = _DB_PREFIX_;
        $blocked = (int) Db::getInstance()->getValue('SELECT COUNT(*) FROM `' . $p . 'skc_log` WHERE reason <> "ok" AND date_add > DATE_SUB(NOW(), INTERVAL 30 DAY)');
        $passed = (int) Db::getInstance()->getValue('SELECT COUNT(*) FROM `' . $p . 'skc_log` WHERE reason = "ok" AND date_add > DATE_SUB(NOW(), INTERVAL 30 DAY)');

        return '<div class="panel"><h3><i class="icon-bar-chart"></i> ' . $this->l('Last 30 days') . '</h3><p>'
            . sprintf($this->l('Blocked: %1$s — Passed: %2$s'), '<strong>' . $blocked . '</strong>', '<strong>' . $passed . '</strong>')
            . '</p></div>';
    }

    protected function renderForm()
    {
        $switch = function ($name, $label, $desc = '') {
            return [
                'type' => 'switch', 'label' => $label, 'name' => $name, 'is_bool' => true, 'desc' => $desc,
                'values' => [['id' => $name . '_on', 'value' => 1, 'label' => $this->l('Yes')], ['id' => $name . '_off', 'value' => 0, 'label' => $this->l('No')]],
            ];
        };
        $fields = [
            'form' => [
                'legend' => ['title' => $this->l('Spam Killer Settings'), 'icon' => 'icon-shield'],
                'input' => [
                    $switch(self::CFG_ENABLED, $this->l('Enable')),
                    ['type' => 'text', 'label' => $this->l('Honeypot field name'), 'name' => self::CFG_HONEYPOT, 'desc' => $this->l('Invisible field; real visitors leave it empty, bots fill it in.')],
                    ['type' => 'text', 'label' => $this->l('Minimum seconds before sending'), 'name' => self::CFG_MIN_SECONDS, 'class' => 'fixed-width-sm', 'desc' => $this->l('Messages sent faster than this after the page was opened are blocked. Default 4.')],
                    $switch(self::CFG_REQUIRE_TOKEN, $this->l('Require form token'), $this->l('Blocks messages posted without loading the contact page (typical for bots).')),
                    ['type' => 'text', 'label' => $this->l('Rate window (seconds)'), 'name' => self::CFG_RATE_WINDOW, 'class' => 'fixed-width-sm'],
                    ['type' => 'text', 'label' => $this->l('Max messages per window and IP'), 'name' => self::CFG_RATE_LIMIT, 'class' => 'fixed-width-sm'],
                    $switch(self::CFG_BLOCK_URLS, $this->l('Block messages containing links')),
                    $switch(self::CFG_BLOCK_SCRIPTS, $this->l('Block messages mostly in foreign scripts'), $this->l('Cyrillic, Chinese, Japanese, Korean, Arabic, Hebrew, Thai, Devanagari. Turn off if you have customers writing in these scripts.')),
                    ['type' => 'textarea', 'label' => $this->l('Blocked keywords'), 'name' => self::CFG_KEYWORDS, 'rows' => 7, 'desc' => $this->l('One per line. Single words match whole words only.')],
                    ['type' => 'textarea', 'label' => $this->l('Blocked e-mail domains'), 'name' => self::CFG_DOMAINS, 'rows' => 7, 'desc' => $this->l('One domain per line; subdomains are included.')],
                    $switch(self::CFG_TURNSTILE_ENABLED, $this->l('Cloudflare Turnstile')),
                    ['type' => 'text', 'label' => $this->l('Turnstile site key'), 'name' => self::CFG_TURNSTILE_SITEKEY],
                    ['type' => 'text', 'label' => $this->l('Turnstile secret key'), 'name' => self::CFG_TURNSTILE_SECRET],
                ],
                'submit' => ['title' => $this->l('Save'), 'name' => 'submitSkcSave'],
            ],
        ];
        $h = new HelperForm();
        $h->show_toolbar = false;
        $h->module = $this;
        $h->name_controller = $this->name;
        $h->default_form_language = (int) Configuration::get('PS_LANG_DEFAULT');
        $h->allow_employee_form_lang = (int) Configuration::get('PS_BO_ALLOW_EMPLOYEE_FORM_LANG');
        $h->submit_action = 'submitSkcSave';
        $h->currentIndex = AdminController::$currentIndex . '&configure=' . $this->name;
        $h->token = Tools::getAdminTokenLite('AdminModules');
        $vals = [];
        foreach ($this->configKeys() as $key) {
            $vals[$key] = Configuration::get($key);
        }
        $h->tpl_vars = ['fields_value' => $vals];

        return $h->generateForm([$fields]);
    }

    protected function renderLogs()
    {
        $rows = Db::getInstance()->executeS('SELECT * FROM `' . _DB_PREFIX_ . 'skc_log` WHERE reason <> "ok" ORDER BY id_skc_log DESC LIMIT 50');
        $action = $this->context->link->getAdminLink('AdminModules', true, [], ['configure' => $this->name]);
        $html = '<div class="panel"><h3><i class="icon-ban"></i> ' . $this->l('Blocked submissions') . '</h3>'
            . '<form method="post" action="' . htmlspecialchars($action, ENT_QUOTES, 'UTF-8') . '"><button class="btn btn-default" name="submitSkcClear" type="submit">' . $this->l('Clear logs') . '</button></form><br>'
            . '<table class="table"><thead><tr><th>' . $this->l('Date') . '</th><th>IP</th><th>' . $this->l('E-mail') . '</th><th>' . $this->l('Reason') . '</th><th>' . $this->l('Message') . '</th></tr></thead><tbody>';
        if ($rows) {
            foreach ($rows as $r) {
                $html .= '<tr><td>' . htmlspecialchars($r['date_add'], ENT_QUOTES, 'UTF-8') . '</td><td>' . htmlspecialchars($r['ip'], ENT_QUOTES, 'UTF-8')
                    . '</td><td>' . htmlspecialchars((string) $r['email'], ENT_QUOTES, 'UTF-8') . '</td><td>' . htmlspecialchars($r['reason'], ENT_QUOTES, 'UTF-8')
                    . '</td><td>' . htmlspecialchars(Tools::substr((string) $r['message_sample'], 0, 80), ENT_QUOTES, 'UTF-8') . '</td></tr>';
            }
        } else {
            $html .= '<tr><td colspan="5">' . $this->l('No blocked submissions yet.') . '</td></tr>';
        }

        return $html . '</tbody></table></div>';
    }
}
