import unittest
from datetime import date

from northwind import formatting as fmt


class FormattingTest(unittest.TestCase):
    def test_money(self) -> None:
        self.assertEqual(fmt.money(125_000, "en"), "$1,250.00 CAD")
        self.assertEqual(fmt.money(125_000, "fr"), "1\u00a0250,00\u00a0$ CA")

    def test_dates(self) -> None:
        self.assertEqual(fmt.day(date(2026, 12, 28), "en"), "Dec 28, 2026")
        self.assertEqual(fmt.day(date(2026, 12, 1), "fr"), "1er déc. 2026")
        self.assertEqual(fmt.moment("2026-11-28T14:14:00Z", "en"), "Nov 28, 2026, 9:14 a.m. ET")
        self.assertEqual(fmt.moment("2026-11-28T14:14:00Z", "fr"), "28 nov. 2026, 9 h 14 HE")

    def test_business_days(self) -> None:
        # Mailed Wednesday November 18; December 1 is business day 9.
        self.assertEqual(fmt.business_days_between(date(2026, 11, 18), date(2026, 12, 1)), 9)
        self.assertEqual(fmt.add_business_days(date(2026, 11, 27), 1), date(2026, 11, 30))


if __name__ == "__main__":
    unittest.main()
