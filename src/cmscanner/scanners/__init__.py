from cmscanner.scanners.drupal import DrupalScanner
from cmscanner.scanners.ghost import GhostScanner
from cmscanner.scanners.joomla import JoomlaScanner
from cmscanner.scanners.moodle import MoodleScanner
from cmscanner.scanners.prestashop import PrestaShopScanner
from cmscanner.scanners.strapi import StrapiScanner
from cmscanner.scanners.wordpress import WordPressScanner

SCANNERS = {
    WordPressScanner.cms: WordPressScanner(),
    JoomlaScanner.cms: JoomlaScanner(),
    DrupalScanner.cms: DrupalScanner(),
    MoodleScanner.cms: MoodleScanner(),
    GhostScanner.cms: GhostScanner(),
    PrestaShopScanner.cms: PrestaShopScanner(),
    StrapiScanner.cms: StrapiScanner(),
}

__all__ = [
    "SCANNERS",
    "DrupalScanner",
    "GhostScanner",
    "JoomlaScanner",
    "MoodleScanner",
    "PrestaShopScanner",
    "StrapiScanner",
    "WordPressScanner",
]
