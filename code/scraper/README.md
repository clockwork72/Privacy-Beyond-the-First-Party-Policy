# Website measurement source

The `scraper_v2` modules document the collection and processing logic in Section 4.1. For the offline path see `code/scripts/synthetic_demo.py`. It checks registrable domains using the bundled Public Suffix List, then segments invented policy documents before graph construction. The release excludes browser traces, proxy settings, private infrastructure and the original crawl inputs. The CPU review does not visit any measured website.

The data file `scraper_v2/data/public_suffix_list.dat` comes from [publicsuffix.org](https://publicsuffix.org/list/) under [MPL 2.0](https://www.mozilla.org/MPL/2.0/). Its original notice and version are in the file.
