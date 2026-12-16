<?php
/**
 * Spam Killer – sign-up checks that need no outside service.
 *
 * Gibberish names ("Qcaca Mptmdyr") are found with a letter model: data/names-trigram.bin holds,
 * for every pair of letters, how likely each next letter is in real first and last names
 * (built from the MIT-licensed Faker name lists of about 40 countries and the public US census
 * surname list). Random letter strings get a high cost per letter, real names a low one.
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
if (!defined('_PS_VERSION_') && PHP_SAPI !== 'cli') {
    exit;
}

class SkcSignupFilter
{
    /** Thresholds for the summed first + last name cost (bits per letter). */
    const LEVEL_STRICT = 9.5;
    const LEVEL_NORMAL = 10.0;
    const LEVEL_RELAXED = 10.8;

    const CTX = '^abcdefghijklmnopqrstuvwxyz';
    const NXT = 'abcdefghijklmnopqrstuvwxyz$';

    protected static $model;

    protected static function model()
    {
        if (self::$model === null) {
            $raw = @file_get_contents(dirname(__DIR__) . '/data/names-trigram.bin');
            self::$model = (is_string($raw) && strlen($raw) === 19683) ? $raw : '';
        }

        return self::$model;
    }

    /**
     * Summed cost of first and last name; 0 when the model is missing or the names are too short.
     *
     * @return float
     */
    public static function nameCost($firstname, $lastname)
    {
        if (self::model() === '') {
            return 0.0;
        }

        return self::fieldCost($firstname) + self::fieldCost($lastname);
    }

    public static function isGibberish($firstname, $lastname, $threshold = self::LEVEL_NORMAL)
    {
        return self::nameCost($firstname, $lastname) >= (float) $threshold;
    }

    /** Company forms and common abbreviations that are not names. */
    const SKIP_WORDS = ['gmbh', 'mbh', 'gbr', 'ohg', 'bvba', 'vof', 'sarl', 'sasu', 'eurl', 'snc', 'ltd', 'llc', 'inc', 'plc',
        'kft', 'sro', 'doo', 'aps', 'edv', 'kfz', 'bvba', 'sprl', 'scrl', 'cvba', 'vzw', 'asbl', 'srls', 'sagl', 'oha', 'mfg', 'sasu', 'gmbh', 'products', 'service', 'services'];

    /**
     * Highest cost of the words of one field. Skipped: words of 3 letters or less (initials such as
     * "Jcbm" are 4, but "Lpk", "ihj" are common Dutch initials), company forms (GmbH, BVBA …) and
     * short abbreviations written in capitals (AJFM, RBC).
     */
    protected static function fieldCost($value)
    {
        $max = 0.0;
        foreach (preg_split('/[\s\-\'’.&,\/()]+/u', (string) $value) as $word) {
            $t = self::fold($word);
            if (strlen($t) <= 3 || in_array($t, self::SKIP_WORDS, true)) {
                continue;
            }
            if (strlen($t) <= 6 && preg_match('/^\p{Lu}+$/u', $word)) {
                continue;
            }
            // initials written as one word ("Jcbm"): four letters without a vowel
            if (strlen($t) === 4 && !preg_match('/[aeiouy]/', $t)) {
                continue;
            }
            $max = max($max, self::wordCost($t));
        }

        return $max;
    }

    protected static function wordCost($t)
    {
        $m = self::model();
        $s = '^^' . $t . '$';
        $n = strlen($s) - 2;
        $sum = 0;
        for ($i = 0; $i < $n; ++$i) {
            $a = strpos(self::CTX, $s[$i]);
            $b = strpos(self::CTX, $s[$i + 1]);
            $c = strpos(self::NXT, $s[$i + 2]);
            $sum += ord($m[($a * 27 + $b) * 27 + $c]);
        }

        return $sum / 16 / $n;
    }

    /** Lower case a-z only; accents and special letters become their plain Latin form. */
    public static function fold($s)
    {
        $s = (string) $s;
        $map = [
            'ß' => 'ss', 'æ' => 'ae', 'Æ' => 'ae', 'œ' => 'oe', 'Œ' => 'oe', 'ø' => 'o', 'Ø' => 'o', 'ł' => 'l', 'Ł' => 'l',
            'đ' => 'd', 'Đ' => 'd', 'ð' => 'd', 'Ð' => 'd', 'þ' => 'th', 'Þ' => 'th', 'ı' => 'i', 'İ' => 'i', 'ħ' => 'h',
        ];
        $s = strtr($s, $map);
        if (class_exists('Normalizer')) {
            $n = Normalizer::normalize($s, Normalizer::FORM_D);
            if (is_string($n)) {
                $s = $n;
            }
        } elseif (function_exists('iconv')) {
            $i = @iconv('UTF-8', 'ASCII//TRANSLIT//IGNORE', $s);
            if (is_string($i)) {
                $s = $i;
            }
        }

        return preg_replace('/[^a-z]/', '', strtolower($s));
    }

    /**
     * @param string $email
     * @param string[] $patterns lines with "*" wildcards, or a regular expression between slashes
     * @param bool $dotTrick block Gmail addresses with three or more dots
     *
     * @return string empty when fine, otherwise the reason
     */
    public static function emailReason($email, array $patterns, $dotTrick = true)
    {
        $email = strtolower(trim((string) $email));
        if (strpos($email, '@') === false) {
            return '';
        }
        list($local, $domain) = explode('@', $email, 2);
        // "j.o.hn.smith@gmail.com": Gmail ignores dots, bots use them to reuse a victim's address.
        // Real addresses with many dots ("mohamad.ali.ktit.mainz") have whole words between the dots.
        if ($dotTrick && in_array($domain, ['gmail.com', 'googlemail.com'], true) && substr_count($local, '.') >= 3) {
            $short = 0;
            foreach (explode('.', $local) as $seg) {
                if (strlen($seg) <= 2) {
                    ++$short;
                }
            }
            if ($short >= 2) {
                return 'email_dot_trick';
            }
        }
        foreach ($patterns as $p) {
            $p = trim($p);
            if ($p === '') {
                continue;
            }
            if (strlen($p) > 2 && $p[0] === '/' && substr($p, -1) === '/') {
                $re = $p . 'i';
            } else {
                $re = '/^' . str_replace('\*', '.*', preg_quote(strtolower($p), '/')) . '$/i';
            }
            if (@preg_match($re, $email)) {
                return 'email_pattern';
            }
        }

        return '';
    }
}
