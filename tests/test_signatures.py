from cmscanner.models import CMS
from cmscanner.signatures import default_store


def test_default_store_has_curated_data():
    store = default_store()
    names = list(store.all_names())
    assert len(names) >= 100
    wp = store.names(CMS.WORDPRESS, "plugins")
    assert "elementor" in wp or "woocommerce" in wp
    assert len(store.names(CMS.DRUPAL, "projects")) > 10
    assert len(store.names(CMS.MOODLE, "plugins")) > 10
