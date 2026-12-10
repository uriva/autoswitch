"""Regression & zero-FP safety tests for the generalizing ML typo & contextual LM stack:
- Physical keyboard-aware DP aligner & SkipBigramIndex (`autoswitch.keyboard_align`)
- Pillar 1: NoisyChannelTypoEngine + TypoMLP (`autoswitch.typo_model`, `models/typo_mlp_{en,he}.npz`)
- Pillar 2: ContextGRULM + ContextTypoResolver (`autoswitch.context_lm`, `models/ctx_lm_{en,he}.npz`)
"""

from __future__ import annotations

import unittest
from pathlib import Path

from autoswitch.config import Config
from autoswitch.context_lm import ContextGRULM
from autoswitch.daemon import AutoSwitchDaemon
from autoswitch.detector import LanguageDetector
from autoswitch.keycodes import string_to_keystrokes
from autoswitch.keyboard_align import keyboard_align
from tests.test_daemon import SimulatedPassthroughDesktop, _tap_keystrokes


class TestMLModels(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.det = LanguageDetector(min_word_length=2)

    def test_models_loaded_and_model_info(self) -> None:
        info = self.det.model_info
        self.assertIn("CharGRU-LM", info)
        self.assertIn("TypoMLP(en,he)", info)
        self.assertIn("ContextGRU-LM(en,he)", info)
        self.assertIn("us", self.det._typo_engines)
        self.assertIn("il", self.det._typo_engines)
        self.assertIn("us", self.det._ctx_resolvers)
        self.assertIn("il", self.det._ctx_resolvers)

    def test_keyboard_align_physical_costs(self) -> None:
        # Cross-hand rollover swap is cheaper than far substitution
        al_xh = keyboard_align("pxiel", "pixel", "us")
        self.assertEqual(al_xh.swap_xhand, 1)
        self.assertAlmostEqual(al_xh.cost, 0.42, places=2)

        # Doubly-adjacent Hebrew graze ('מחצחיק' -> 'מצחיק') is very cheap
        al_he = keyboard_align("מחצחיק", "מצחיק", "il")
        self.assertEqual(al_he.ins_dbl_adj, 1)
        self.assertAlmostEqual(al_he.cost, 0.38, places=2)

        # 3-char cyclic rollover ('emila' -> 'email')
        al_rot = keyboard_align("emila", "email", "us")
        self.assertEqual(al_rot.rot3_cnt, 1)
        self.assertAlmostEqual(al_rot.cost, 0.92, places=2)

        # Multi-edit DL=4 ('usbortiidnate' -> 'subordinate') decomposes cleanly
        al_multi = keyboard_align("usbortiidnate", "subordinate", "us")
        self.assertLessEqual(al_multi.cost, 2.3)

    def test_pillar1_typo_mlp_generalization_and_zero_fp_safety(self) -> None:
        eng_en = self.det._typo_engines["us"]
        eng_he = self.det._typo_engines["il"]

        # Positive zero-shot generalization (EN & HE multi-edit and single-edit)
        for typ, exp in [
            ("usbortiidnate", "subordinate"),
            ("unfortuante", "unfortunate"),
            ("comprehesnive", "comprehensive"),
            ("enconmiscs", "economics"),
            ("epxerienmt", "experiment"),
            ("menaingulf", "meaningful"),
            ("usnderstsand", "understand"),
            ("retnetion", "retention"),
        ]:
            pred = eng_en.suggest(typ)
            self.assertIsNotNone(pred, f"Expected Pillar 1 EN fix for {typ!r}")
            self.assertEqual(pred.target, exp)

        for typ, exp in [
            ("מחצחיק", "מצחיק"),
            ("אופטעימיזציה", "אופטימיזציה"),
        ]:
            pred = eng_he.suggest(typ)
            self.assertIsNotNone(pred, f"Expected Pillar 1 HE fix for {typ!r}")
            self.assertEqual(pred.target, exp)

        # Strict negative safety: real words, rare dict words, C/POSIX prefixes,
        # productive morphology, missing-space compounds, filenames, Title/UPPER
        for safe_en in (
            "subordinate", "economics", "wrier", "ctime", "fstat", "fclose",
            "fgets", "epoll", "ebook", "iphone", "justadded", "untested",
            "duckdb", "instantdb", "dmoe", "tewx", "emila",
        ):
            self.assertIsNone(
                eng_en.suggest(safe_en),
                f"False positive Pillar 1 EN fix on {safe_en!r}",
            )

        for safe_det in ("Usbortiidnate", "USBORTIIDNATE", "usbortiidnate.py", "Enconmiscs"):
            self.assertIsNone(
                self.det.suggest_minor_typo(string_to_keystrokes(safe_det, "us"), "us"),
                f"False positive detector ML fix on {safe_det!r}",
            )

        for safe_he in ("מצחיק", "אופטימיזציה", "כוחלכם", "והתפקיד", "שלומך"):
            self.assertIsNone(
                eng_he.suggest(safe_he),
                f"False positive Pillar 1 HE fix on {safe_he!r}",
            )

    def test_pillar2_context_lm_oov_and_trigram_generalization_and_safety(self) -> None:
        # Mode A (OOV + left context): generalizes beyond single-word hardcoded lists
        # (note: 'comcics', 'priavaacyt', and 'thiguoght' were pruned from _EN_CTX_AFTER_PREV)
        for prev_w, typ, exp in [
            ("the", "comcics", "comics"),
            ("a", "comcics", "comics"),
            ("a", "priavaacyt", "privacy"),
            ("i", "thiguoght", "thought"),
            ("we", "thiguoght", "thought"),
        ]:
            res = self.det.suggest_context_typo(
                string_to_keystrokes(prev_w, "us"),
                string_to_keystrokes(typ, "us"),
                "us",
            )
            self.assertIsNotNone(res, f"Expected neural OOV context fix for '{prev_w} {typ}'")
            self.assertEqual(res[0].to_text, exp)
            self.assertFalse(res[1])

        # Hebrew Mode A generalization ('רוצה תשגיד' -> 'שתגיד')
        res_he = self.det.suggest_context_typo(
            string_to_keystrokes("רוצה", "il"),
            string_to_keystrokes("תשגיד", "il"),
            "il",
        )
        self.assertIsNotNone(res_he)
        self.assertEqual(res_he[0].to_text, "שתגיד")
        self.assertFalse(res_he[1])

        # Mode A negative safety: real words, C/POSIX prefixes, Title-Case, punctuated prev, ambiguous 4-5 char
        for prev_w, safe_w in [
            ("other", "wrier"),
            ("calc", "ctime"),
            ("of", "fstat"),
            ("the", "eheader"),
            ("a", "dmoe"),
            ("for", "tewx"),
            ("hi", "emila"),
            ("to", "emila"),
            ("the", "Comcics"),
            ("a", "Priavaacyt"),
            ("we,", "thiguoght"),
        ]:
            self.assertIsNone(
                self.det.suggest_context_typo(
                    string_to_keystrokes(prev_w, "us"),
                    string_to_keystrokes(safe_w, "us"),
                    "us",
                ),
                f"False positive Mode A context fix on '{prev_w} {safe_w}'",
            )

        # Mode B (Real-word 3-6 char trigram swaps/grazes) on UNSEEN English & Hebrew phrases
        for p0, p1, p2, exp_p1 in [
            ("where", "ware", "you", "are"),
            ("they", "ware", "going", "are"),
            ("want", "top", "go", "to"),
            ("need", "top", "fix", "to"),
        ]:
            res_t = self.det.suggest_trigram_context_typo(
                string_to_keystrokes(p0, "us"),
                string_to_keystrokes(p1, "us"),
                string_to_keystrokes(p2, "us"),
                "us",
            )
            self.assertIsNotNone(res_t, f"Expected neural trigram fix for '{p0} {p1} {p2}'")
            self.assertEqual(res_t[0].to_text, f"{exp_p1} {p2}")
            self.assertEqual(res_t[1], 1)

        res_he_tri = self.det.suggest_trigram_context_typo(
            string_to_keystrokes("הוא", "il"),
            string_to_keystrokes("במאת", "il"),
            string_to_keystrokes("לא", "il"),
            "il",
        )
        self.assertIsNotNone(res_he_tri)
        self.assertEqual(res_he_tri[0].to_text, "באמת לא")

        # Mode B negative safety: valid English & Hebrew real-word phrases stay untouched
        for p0, p1, p2 in [
            ("kitchen", "ware", "today"),
            ("the", "top", "of"),
            ("on", "top", "of"),
            ("go", "top", "it"),
            ("a", "coed", "dorm"),
            ("need", "ot", "pay"),
            ("where", "Ware", "you"),
            ("where,", "ware", "you"),
        ]:
            self.assertIsNone(
                self.det.suggest_trigram_context_typo(
                    string_to_keystrokes(p0, "us"),
                    string_to_keystrokes(p1, "us"),
                    string_to_keystrokes(p2, "us"),
                    "us",
                ),
                f"False positive Mode B trigram fix on '{p0} {p1} {p2}'",
            )

        for p0, p1, p2 in [
            ("לסיעה", "לש", "הוא"),
            ("לסיעה", "לש", "יש"),
            ("הוא", "לש", "בצק"),
            ("אתם", "תקפידו", "על"),
        ]:
            self.assertIsNone(
                self.det.suggest_trigram_context_typo(
                    string_to_keystrokes(p0, "il"),
                    string_to_keystrokes(p1, "il"),
                    string_to_keystrokes(p2, "il"),
                    "il",
                ),
                f"False positive HE Mode B trigram fix on '{p0} {p1} {p2}'",
            )

    def test_daemon_passthrough_unseen_neural_context_and_safety(self) -> None:
        # Unseen real-word contextual fixes via full daemon replay with multi-word context
        for typed_phrase, expected in [
            ("where ware you", "where are you "),
            ("i want top go", "i want to go "),
            ("we need top fix", "we need to fix "),
            ("we thiguoght: maybe", "we thought: maybe "),
            ("this is enconmiscs", "this is economics "),
            # Safety: real phrases stay untouched
            ("buy kitchen ware today", "buy kitchen ware today "),
            ("at the top of", "at the top of "),
            ("need ot pay", "need ot pay "),
        ]:
            desktop = SimulatedPassthroughDesktop(initial_layout="us")
            cfg = Config(
                enabled=True,
                layouts=["us", "il"],
                min_word_length=2,
                key_delay_ms=0.0,
                pre_delete_settle_ms=0.0,
                switch_settle_ms=0.0,
                switch_timeout_ms=100.0,
            )
            self.det.ignore_words = set()
            daemon = AutoSwitchDaemon(
                config=cfg,
                layout_mgr=desktop,
                detector=self.det,
                monitor=desktop,
                vkbd=desktop,
            )
            for w in typed_phrase.split(" "):
                daemon.process_events(_tap_keystrokes(desktop, string_to_keystrokes(w, "us"), trailing_space=True))
            self.assertEqual(desktop.text, expected, f"Replay mismatch for {typed_phrase!r}")

    def test_ml_leading_echo_hebrew_and_web_noise_context(self) -> None:
        # Leading anticipatory echo alignment fix: single leading echo -> dl_ops=1, ins_echo=1
        al_he = keyboard_align("מבאמת", "באמת", "il")
        self.assertEqual(al_he.dl_ops, 1)
        self.assertEqual(al_he.ins_echo, 1)
        self.assertAlmostEqual(al_he.cost, 0.68, places=2)
        # Never stack two leading anticipatory echoes ('nelines' -> 'lines' stays ins_far=1)
        al_ne = keyboard_align("nelines", "lines", "us")
        self.assertGreater(al_ne.ins_far, 0)

        # Hebrew OOV double-proclitic anticipatory echo resolved by ContextGRU-LM ('איזה מגניב זה מבאמת' -> 'באמת')
        res_he = self.det.suggest_context_typo(
            string_to_keystrokes("זה", "il"),
            string_to_keystrokes("מבאמת", "il"),
            "il",
            prev_context_words=("איזה", "מגניב"),
        )
        self.assertIsNotNone(res_he)
        self.assertEqual(res_he[0].to_text, "באמת")
        self.assertFalse(res_he[1])

        # Safety: real Hebrew מ+ב nouns/forms stay untouched
        for prev_he, word_he in [
            (["אני", "חוזר"], "מברלין"),
            (["זה", "מגיע"], "מבלוג"),
            (["הודעה", "חדשה"], "מבוט"),
            (["הוא", "יצא"], "מבניין"),
            (["התוצאה"], "מבדיקה"),
            (["לקחתי", "כסף"], "מבנק"),
            (["זה", "מגיע"], "מבחוץ"),
        ]:
            self.assertIsNone(
                self.det._ctx_resolvers["il"].resolve_oov(prev_he, word_he),
                f"False positive HE context fix on {prev_he} + {word_he}",
            )

        # English web-noise (0 < cur_z <= 1.9) contextual omission/swap recovery
        for prev_en, typo_en, exp_en in [
            (["or", "for", "personal"], "assitance", "assistance"),
            (["is", "your"], "responsibilty", "responsibility"),
            (["at", "the"], "univeristy", "university"),
            (["are", "very"], "differnt", "different"),
        ]:
            res_en = self.det.suggest_context_typo(
                string_to_keystrokes(prev_en[-1], "us"),
                string_to_keystrokes(typo_en, "us"),
                "us",
                prev_context_words=tuple(prev_en[:-1]),
            )
            self.assertIsNotNone(res_en, f"Expected web-noise ctx fix for {prev_en} + {typo_en!r}")
            self.assertEqual(res_en[0].to_text, exp_en)
            self.assertFalse(res_en[1])

        # Safety: rare real English words & Title/UPPER variants stay untouched
        for prev_s, safe_w in [
            (["for", "personal"], "Assitance"),
            (["for", "personal"], "ASSITANCE"),
            (["the", "wooden"], "mullion"),
            (["a", "political"], "expedience"),
            (["the", "sharp"], "parries"),
            (["for", "his"], "glowers"),
        ]:
            self.assertIsNone(
                self.det.suggest_context_typo(
                    string_to_keystrokes(prev_s[-1], "us"),
                    string_to_keystrokes(safe_w, "us"),
                    "us",
                    prev_context_words=tuple(prev_s[:-1]),
                ),
                f"False positive web-noise ctx fix on {prev_s} + {safe_w!r}",
            )

        # Mode B trigram web-noise omission recovery ('humans shoud be' -> 'should be', 'he woud come' -> 'would come')
        for prev_t, mid_t, nxt_t, exp_t in [
            (["happened", "that", "humans"], "shoud", "be", "should be"),
            (["i", "think", "we"], "shoud", "go", "should go"),
            (["he", "said", "he"], "woud", "come", "would come"),
            (["if", "you"], "coud", "help", "could help"),
        ]:
            res_t = self.det.suggest_trigram_context_typo(
                string_to_keystrokes(prev_t[-1], "us"),
                string_to_keystrokes(mid_t, "us"),
                string_to_keystrokes(nxt_t, "us"),
                "us",
                prev_context_words=tuple(prev_t[:-1]),
            )
            self.assertIsNotNone(res_t, f"Expected Mode B trigram omit fix on {prev_t[-2:]} {mid_t!r} {nxt_t!r}")
            self.assertEqual(res_t[0].to_text, exp_t)


if __name__ == "__main__":
    unittest.main(verbosity=2)
