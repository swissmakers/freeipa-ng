"""Read-only certificate dashboard, sorting and visibility."""

from datetime import datetime
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from ipaserver.plugins import cert


pytestmark = pytest.mark.tier0


def entry(serial, status, end):
    return dict(serial_number=serial, status=status, valid_not_after=end)


def test_inventory_counts_before_paging():
    rows = [
        entry(4, 'VALID', 'Fri Jan 01 00:00:00 2027 UTC'),
        entry(900, 'VALID', 'Sun Jan 31 00:00:00 2027 UTC'),
        entry(1, 'VALID', 'Sun Jan 31 00:00:01 2027 UTC'),
        entry(2, 'EXPIRED', 'Mon Jan 01 00:00:00 2024 UTC'),
        entry(3, 'REVOKED_EXPIRED', 'Mon Jan 01 00:00:00 2024 UTC'),
        entry(5, 'REVOKED', 'Sun Jan 31 00:00:00 2027 UTC'),
        entry(6, None, None),
    ]
    for view, serials in [('valid', [4, 900, 1]), ('expiring', [4, 900]),
                          ('expired', [2]), ('revoked', [3, 5])]:
        page = cert._inventory_page(rows, datetime(2027, 1, 1), view, 0, 50,
                                    'valid_not_after', False)
        assert [r['serial_number'] for r in page['result']] == serials
        assert page['count'] == len(serials)
        assert page['counts'] == dict(valid=3, expiring=2, expired=1,
                                      revoked=2, all=7)


def test_inventory_uses_callers_cert_find():
    rows = [entry(str(2 ** 126 + n), 'VALID', 'Sun Jan 31 00:00:01 2027 UTC')
            for n in range(76)]
    find = Mock(return_value=dict(result=rows, truncated=False))
    fake = SimpleNamespace(api=SimpleNamespace(Command=SimpleNamespace(
        cert_find=find)))
    page = cert.cert_inventory.execute(fake, subject='www', offset=50,
                                       sort='serial_number', descending=True)
    find.assert_called_once_with(sizelimit=0, subject='www')
    assert page['count'] == 76
    assert page['result'] == rows[25::-1]
    find.return_value['truncated'] = True
    assert not cert.cert_inventory.execute(fake)['counts']
