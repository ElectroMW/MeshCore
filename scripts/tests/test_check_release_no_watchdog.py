import atexit
import io
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
import check_release_no_watchdog as c  # noqa: E402

SHA = 'a' * 40


class Src:
    """A throwaway source folder."""
    def __init__(self, files):
        self.dir = tempfile.TemporaryDirectory()
        atexit.register(shutil.rmtree, self.dir.name, True)
        for rel, text in files.items():
            p = os.path.join(self.dir.name, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, 'w') as fh:
                fh.write(text)

    def run(self, *extra):
        out = io.StringIO()
        with redirect_stdout(out):
            code = c.main([self.dir.name, *extra])
        return code, out.getvalue()


def refused(files):
    code, out = Src(files).run()
    return code == 1, out


class Passes(unittest.TestCase):
    def ok(self, files):
        code, out = Src(files).run()
        self.assertEqual(code, 0, out)

    def test_plain_code(self):
        self.ok({'src/a.cpp': 'void f() { delay(1); }\n'})

    def test_comments_and_strings(self):
        self.ok({'examples/x/a.cpp': '// NRF_WDT is the watchdog, wdtStart() starts it\n'
                                      '/* esp_task_wdt_init(5, true);\n watchdog_enable(1,1); */\n'
                                      'const char* s = "resetGuardTick NRF_WDT";\n'})

    def test_ini_comment(self):
        self.ok({'platformio.ini': '; +<../examples/simple_repeater/ResetGuard.cpp>\n'
                                    'build_flags = -Os ; no ResetGuard here\n'})

    def test_documentation(self):
        self.ok({'docs/wd.md': 'wdtStart() NRF_WDT esp_task_wdt_init', 'README.md': 'watchdog_enable',
                 'src/a.cpp': 'int x;\n'})

    def test_feeding_only(self):
        self.ok({'examples/x/m.cpp': 'void loop() {\n resetGuardFeed();\n nrf_wdt::wdtFeed();\n'
                                      ' esp_task_wdt_reset();\n watchdog_update();\n'
                                      ' NRF_WDT->RR[0] = 0x6E524635;\n nrf_wdt_reload_request_set(x);\n}\n'})

    def test_stock_reset_reason_names(self):
        self.ok({'src/helpers/ESP32Board.h': 'case ESP_RST_TASK_WDT: return "Task watchdog reset";\n',
                 'src/helpers/NRF52Board.cpp': 'if (reason & POWER_RESETREAS_DOG_Msk) return "Watchdog";\n',
                 'src/helpers/ExternalWatchdogManager.h': 'class ExternalWatchdogManager {};\n'})

    def test_stock_external_chip_boards(self):
        self.ok({'variants/heltec_mesh_solar/platformio.ini': '  -D HAS_EXTERNAL_WATCHDOG\n',
                 'variants/heltec_tower_v2/variant.h': '#define HAS_EXTERNAL_WATCHDOG\n',
                 'examples/simple_repeater/main.cpp': '#ifdef HAS_EXTERNAL_WATCHDOG\n external_watchdog.begin();\n#endif\n'})

    def test_settings_move_pause_and_restore(self):
        self.ok({c.SETTINGS_FILE: '    disableCore0WDT();\n    const bool ok = esp_vfs_spiffs_register(&conf) == ESP_OK;\n'
                                   '    enableCore0WDT();\n'})


class Refused(unittest.TestCase):
    def bad(self, files, word=None):
        r, out = refused(files)
        self.assertTrue(r, out)
        self.assertIn('not allowed in a release', out)
        if word:
            self.assertIn(word, out)
        return out

    def test_nrf_register(self):
        self.bad({'examples/a/w.cpp': 'void f(){ NRF_WDT->TASKS_START = 1; }\n'}, 'examples/a/w.cpp:1')

    def test_nrf_register_base(self):
        self.bad({'src/w.cpp': '#define W 0x40010000\n'})

    def test_nrf_wdt_namespace_start(self):
        self.bad({'src/w.cpp': 'void f(){ nrf_wdt::wdtStart(); }\n'})

    def test_nrfx_calls(self):
        self.bad({'src/w.cpp': 'nrfx_wdt_enable();\n'})

    def test_wdtstart_call(self):
        self.bad({'src/w.cpp': 'void g(){ wdtStart(); }\n'})

    def test_esp32_task_wdt(self):
        self.bad({'src/w.cpp': 'esp_task_wdt_init(5, true);\n'}, 'ESP32')

    def test_esp32_reset_guard_timer(self):
        self.bad({'src/w.cpp': 'args.callback = resetGuardTick;\n'}, 'ESP32')

    def test_esp32_core_wdt_elsewhere(self):
        self.bad({'src/w.cpp': 'enableLoopWDT();\n'})

    def test_rp2040(self):
        self.bad({'src/w.cpp': 'watchdog_enable(8000, 1);\n'}, 'RP2040')

    def test_resetguard_start_and_boot(self):
        self.bad({'src/w.cpp': 'void setup(){ resetGuardBoot(); }\n'})
        self.bad({'src/w.cpp': 'void setup(){ resetGuardStart(); }\n'})

    def test_start_in_variants_own_folder(self):
        out = self.bad({'variants/rak4631/target.cpp': 'void radio_init(){ NRF_WDT->TASKS_START = 1; }\n'},
                       'variants/rak4631/target.cpp:1')
        self.assertIn('nRF52', out)
        self.bad({'variants/heltec_v4/target.cpp': 'void radio_init(){ esp_task_wdt_add(NULL); }\n'})
        self.bad({'variants/rp/target.cpp': 'void i(){ rp2040.wdt_begin(5000); }\n'})

    def test_ini_pulls_in_watchdog_source(self):
        self.bad({'platformio.ini': 'build_src_filter = +<../examples/simple_repeater/ResetGuard.cpp>\n'})

    def test_watchdog_file_name_alone(self):
        self.bad({'examples/simple_repeater/NrfWatchdog.h': '// empty\n'}, 'NrfWatchdog.h')

    def test_external_chip_on_other_board(self):
        self.bad({'variants/other/platformio.ini': '  -D HAS_EXTERNAL_WATCHDOG\n'}, 'variants/other')

    def test_start_after_a_comment_on_same_line(self):
        self.bad({'src/w.cpp': '/* x */ wdtStart(); // y\n'})

    def test_stage0_lora_update_watchdog_of_0_3_is_refused(self):
        self.bad({'examples/simple_repeater/NrfOtaLayout.h':
                 'constexpr uint32_t kWdtBase = 0x40010000;\ninline bool wdtRunning() { return 1; }\n'
                 'inline void wdtStart() {\n  if (wdtRunning()) return;\n}\ninline void wdtFeed() {}\n',
                 'boards/nrf_ota_stage0/stage0.cpp': '  nrf_ota::wdtStart();  // copy job\n  nrf_ota::wdtFeed();\n'})

    def test_extra_start_in_stage0_files_still_refused(self):
        self.bad({'boards/nrf_ota_stage0/stage0.cpp': 'nrf_wdt::wdtStart();\nNRF_WDT->TASKS_START = 1;\n'})
        self.bad({'examples/simple_repeater/NrfOtaLayout.h': 'void h(){ wdtStart(); }\n'})

    def test_settings_exception_is_exact(self):
        self.bad({c.SETTINGS_FILE: 'enableCore0WDT();\n'})
        self.bad({c.SETTINGS_FILE: 'disableCore0WDT();\nint ok=1;\nenableCore0WDT();\nenableCore0WDT();\n'})

    def test_message_names_file_in_plain_words(self):
        r, out = refused({'examples/simple_repeater/ResetGuard.cpp': 'void resetGuardTick(void*){}\n'})
        self.assertIn('A watchdog is started in examples/simple_repeater/ResetGuard.cpp', out)
        self.assertIn('not allowed in a release', out)


class Approval(unittest.TestCase):
    FILES = {'src/w.cpp': 'void g(){ wdtStart(); }\n'}

    def run_with(self, line, tag='bbn-brew-v0.4.0', sha=SHA):
        s = Src(self.FILES)
        f = os.path.join(s.dir.name, 'approved.txt')
        if line is not None:
            with open(f, 'w') as fh:
                fh.write('# approvals\n' + line + '\n')
        return s.run('--tag', tag, '--source-sha', sha, '--approvals', f)

    def test_recorded_proof_and_ok_passes(self):
        code, out = self.run_with('bbn-brew-v0.4.0 %s PROOF=run-12 OWNER_OK=Sam 2027-01-02' % SHA)
        self.assertEqual(code, 0, out)

    def test_other_tag_or_commit_still_refused(self):
        self.assertEqual(self.run_with('bbn-brew-v0.4.1 %s PROOF=p OWNER_OK=Sam' % SHA)[0], 1)
        self.assertEqual(self.run_with('bbn-brew-v0.4.0 %s PROOF=p OWNER_OK=Sam' % ('b' * 40))[0], 1)

    def test_missing_proof_or_ok_refused(self):
        self.assertEqual(self.run_with('bbn-brew-v0.4.0 %s PROOF= OWNER_OK=Sam' % SHA)[0], 1)
        self.assertEqual(self.run_with('bbn-brew-v0.4.0 %s PROOF=p' % SHA)[0], 1)

    def test_no_record_file_refused(self):
        self.assertEqual(self.run_with(None)[0], 1)


if __name__ == '__main__':
    unittest.main()
