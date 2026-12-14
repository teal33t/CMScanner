from cmscanner.scanners.drupal import DrupalScanner
from cmscanner.scanners.joomla import JoomlaScanner
from cmscanner.scanners.moodle import MoodleScanner
from cmscanner.scanners.wordpress import WordPressScanner

SCANNERS = {
    WordPressScanner.cms: WordPressScanner(),
    JoomlaScanner.cms: JoomlaScanner(),
    DrupalScanner.cms: DrupalScanner(),
    MoodleScanner.cms: MoodleScanner(),
}

__all__ = ["SCANNERS", "DrupalScanner", "JoomlaScanner", "MoodleScanner", "WordPressScanner"]
