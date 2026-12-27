"""Offline regression tests for the file validity indicator (issue #7).

The tests run Qt with the ``offscreen`` platform plugin, so no display or
real user interaction is required.  Only temporary files are used.
"""

import os
import sys
from pathlib import Path

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# app.py loads its UI file through a path relative to the working directory.
os.chdir(REPO_ROOT)

import pytest
from PyQt5.QtWidgets import QApplication, QStyle

import app as app_module
from app import App


@pytest.fixture(scope='session')
def qapp():
    application = QApplication.instance() or QApplication([])
    yield application


@pytest.fixture
def window(qapp):
    main_window = App()
    yield main_window
    main_window.close()
    main_window.deleteLater()
    qapp.processEvents()


def standard_icon_key(qapp, standard_pixmap):
    """Return the cache key of the 16x16 pixmap of a QStyle standard icon."""
    icon = qapp.style().standardIcon(standard_pixmap)
    return icon.pixmap(16, 16).cacheKey()


def label_pixmap_key(window):
    return window.lblFileStatus.pixmap().cacheKey()


def test_get_file_status_empty_inputs():
    assert App.getFileStatus('') == 'empty'
    assert App.getFileStatus('   ') == 'empty'
    assert App.getFileStatus(None) == 'empty'


def test_get_file_status_existing_file(tmp_path):
    selected = tmp_path / 'document with spaces.txt'
    selected.write_bytes(b'temporary fixture')

    assert App.getFileStatus(str(selected)) == 'valid'
    assert App.getFileStatus('  {0}  '.format(selected)) == 'valid'


def test_get_file_status_missing_path_and_directory(tmp_path):
    assert App.getFileStatus(str(tmp_path / 'does-not-exist.txt')) == 'invalid'
    # Directories are not valid files for the encryptor either.
    assert App.getFileStatus(str(tmp_path)) == 'invalid'


def test_initial_state_warns_that_no_file_is_selected(window, qapp):
    status = window.lblFileStatus.property('fileStatus')

    assert status == 'empty'
    assert window.lblFileStatus.toolTip() == App.fileStatusMessages['empty']
    assert window.lblFileStatus.accessibleName() == App.fileStatusMessages['empty']
    assert not window.lblFileStatus.pixmap().isNull()
    assert label_pixmap_key(window) == standard_icon_key(qapp, QStyle.SP_MessageBoxWarning)


def test_missing_path_shows_error_icon(window, qapp, tmp_path):
    window.leFile.setText(str(tmp_path / 'missing.txt'))

    assert window.lblFileStatus.property('fileStatus') == 'invalid'
    assert window.lblFileStatus.toolTip() == App.fileStatusMessages['invalid']
    assert label_pixmap_key(window) == standard_icon_key(qapp, QStyle.SP_MessageBoxCritical)
    assert label_pixmap_key(window) != standard_icon_key(qapp, QStyle.SP_MessageBoxWarning)


def test_existing_file_shows_valid_icon_and_clearing_restores_warning(window, qapp, tmp_path):
    selected = tmp_path / 'fixture.txt'
    selected.write_bytes(b'temporary fixture')
    warning_key = standard_icon_key(qapp, QStyle.SP_MessageBoxWarning)
    error_key = standard_icon_key(qapp, QStyle.SP_MessageBoxCritical)

    window.leFile.setText(str(selected))

    assert window.lblFileStatus.property('fileStatus') == 'valid'
    assert window.lblFileStatus.toolTip() == App.fileStatusMessages['valid']
    assert label_pixmap_key(window) == standard_icon_key(qapp, QStyle.SP_DialogApplyButton)
    assert label_pixmap_key(window) not in (warning_key, error_key)

    window.leFile.setText('')

    assert window.lblFileStatus.property('fileStatus') == 'empty'
    assert label_pixmap_key(window) == warning_key


def test_switching_between_paths_updates_the_icon(window, qapp, tmp_path):
    existing = tmp_path / 'existing.txt'
    existing.write_bytes(b'temporary fixture')
    missing = tmp_path / 'missing.txt'
    error_key = standard_icon_key(qapp, QStyle.SP_MessageBoxCritical)

    window.leFile.setText(str(missing))
    assert window.lblFileStatus.property('fileStatus') == 'invalid'

    window.leFile.setText(str(existing))
    assert window.lblFileStatus.property('fileStatus') == 'valid'

    window.leFile.setText(str(missing))
    assert window.lblFileStatus.property('fileStatus') == 'invalid'
    assert label_pixmap_key(window) == error_key


def test_select_file_dialog_updates_the_icon(window, qapp, tmp_path, monkeypatch):
    selected = tmp_path / 'picked.bin'
    selected.write_bytes(b'temporary fixture')

    class FakeFileDialog:
        @staticmethod
        def getOpenFileName(*args, **kwargs):
            return (str(selected), '')

    monkeypatch.setattr(app_module, 'QFileDialog', FakeFileDialog)

    window.selectFile()

    assert window.leFile.text() == str(selected)
    assert window.lblFileStatus.property('fileStatus') == 'valid'
    assert label_pixmap_key(window) == standard_icon_key(qapp, QStyle.SP_DialogApplyButton)


def test_status_icon_is_placed_between_file_field_and_select_button(window):
    layout = window.horizontalLayout_2
    indexes = {
        'file': layout.indexOf(window.leFile),
        'status': layout.indexOf(window.lblFileStatus),
        'button': layout.indexOf(window.pbSelectFile)
    }

    assert all(index >= 0 for index in indexes.values())
    assert indexes['file'] < indexes['status'] < indexes['button']
