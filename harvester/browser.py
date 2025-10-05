import logging
import os
import platform
import subprocess
import tempfile
import shutil
from collections.abc import Iterable
from enum import Enum
from functools import partial
from threading import Thread
from typing import List, Tuple, Union
from uuid import uuid4

log = logging.getLogger('harvester')

# TODO: simplify since we are only supporting chrome now

browsers = {
    'chrome': 'Google Chrome',
}

restart_commands = {
    'Darwin': 'killall "{app}"',
    'Windows': 'TASKKILL /IM {browser}.exe /F',
    'Linux': 'pkill -f {browser}'
}


class BrowserEnum(Enum):
    CHROME = 'chrome'


def read_osx_defults(plist: str, binary: str) -> str:
    """
    Looks for the preferences files that indicate from which location
    the specified browser was launched last.
    """
    import plistlib  # pylint: disable=import-error
    plist_file = f'{os.environ["HOME"]}/Library/Preferences/{plist}.plist'
    if os.path.exists(plist_file):
        with open(plist_file, 'rb') as f:
            binary_path = plistlib.load(f).get('LastRunAppBundlePath')
        if binary_path is not None:
            return os.path.join(binary_path, 'Contents', 'MacOS', binary)


def read_windows_registry(browser: str) -> str:
    """
    Reads the Windows registry to find the paths to the specified browser.
    """

    import winreg as reg  # pylint: disable=import-error
    reg_path = f'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\{browser}.exe'
    exe_path = None
    for install_type in reg.HKEY_CURRENT_USER, reg.HKEY_LOCAL_MACHINE:
        try:
            reg_key = reg.OpenKey(install_type, reg_path, 0, reg.KEY_READ)
            exe_path = reg.QueryValue(reg_key, None)
            reg_key.Close()
            if not os.path.isfile(exe_path):
                continue
        except WindowsError:  # pylint:disable=undefined-variable
            pass
        else:
            break
    return exe_path


def read_linux_binary(_browser: str) -> str:
    """
    Attempts to locate a Chromium-based browser on Linux by checking common
    executable names on PATH.
    """
    candidates = [
        'google-chrome',
        'google-chrome-stable',
        'chromium',
        'chromium-browser'
    ]
    for name in candidates:
        path = shutil.which(name)
        if path:
            return path
    return None


registry = {
    'Darwin': {
        'chrome': partial(read_osx_defults, 'com.google.Chrome', 'Google Chrome'),
    },
    'Windows': {
        'chrome': partial(read_windows_registry, 'chrome'),
    },
    'Linux': {
        'chrome': partial(read_linux_binary, 'chrome'),
    }
}


def get_browser_binary_location(browser: str) -> str:
    """
    Generalized function to find the default installs of popular browsers
    regardless of running OS
    """
    try:
        return registry.get(platform.system())[browser]()
    except KeyError:
        return None


def launch(domain: Union[str, List[str]], server_address: Tuple[str, int], browser: Union[BrowserEnum, str] = BrowserEnum.CHROME,
           restart: bool = False, width: int = 400, height: int = 580, browser_args: List[str] = [],
           extensions: str = None, verbose: bool = False):
    domain = domain if isinstance(domain, Iterable) else[domain]
    server = f'{server_address[0]}:{server_address[1]}'

    if browser is not BrowserEnum:
        try:
            browser = BrowserEnum(browser)
            execute_path = False
        except ValueError:
            execute_path = True

    if not execute_path:
        browser = browser.value

    system = platform.system()
    browser_command = []

    if not execute_path:
        binary_location = get_browser_binary_location(browser)
        if binary_location:
            browser_command.append(binary_location)
        else:
            raise RuntimeError(
                'Could not automatically locate a Chromium-based browser.\n'
                'Supported OS: macOS, Windows, and Linux. The harvester could not find Chrome/Chromium\n'
                'in its default location or on your PATH.\n'
                'Try passing the full path to the browser executable or the command you\'d use to launch it instead.'
            )
    else:
        browser_command.append(browser)

    temp_dir = tempfile.TemporaryDirectory()
    user_data_dir = f'--user-data-dir={os.path.join(temp_dir.name, "Profiles")}'

    if restart:
        if not execute_path:
            try:
                os.system(restart_commands[system].format(
                    browser=browser,
                    app=browsers[browser]
                ))
            except KeyError:
                raise RuntimeError('Can not automatically restart your browser on your system.\n'
                                   '(Psst! Open an issue if you\'d like to see this functionality in the future.'
                                   )
        raise RuntimeError(
            'Cannot restart browser when passing path as browser parameter.')
    else:
        browser_command.append(user_data_dir)

    if extensions:
        browser_command.append(f'--load-extension={extensions}')

    host_rules = []
    for d in domain:
        host_rules.append(
            f'MAP {d} {server}')

    browser_command.extend(browser_args)
    browser_command.extend((
        '--no-default-browser-check',
        '--no-check-default-browser',
        '--no-first-run',
        f'--host-rules={",".join(host_rules)}',
        f"--window-size={width},{height}",
    ))

    if len(domain) == 1:
        browser_command.append(f'--app=http://{domain[0]}')
    else:
        browser_command.append(f'--app=http://{server}/domains')

    thread = Thread(target=subprocess.run, args=(
        browser_command,), kwargs={'capture_output': not verbose}, daemon=True)
    thread.start()
    return thread
