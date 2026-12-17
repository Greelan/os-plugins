<?php

/*
 * Copyright (C) 2026 Greelan
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

namespace OPNsense\Blocky\FieldTypes;

use OPNsense\Base\FieldTypes\CSVListField;
use OPNsense\Base\Validators\CallbackValidator;

/**
 * Class CacheExcludeField
 *
 * Patterns for names Blocky does not cache. It compiles them with Go's RE2 only once it serves, so
 * blocky validate does not check them, and exits on one it cannot.
 *
 * @package OPNsense\Blocky\FieldTypes
 */
class CacheExcludeField extends CSVListField
{
    /* one element of Go's regular expression syntax (go doc regexp/syntax); of its Unicode classes only the
     * general categories, as PCRE knows more names than Go does */
    private const GO_ELEMENT = '/
        (?<open>\((?![?*])|\(\?(?:P?<[0-9A-Za-z_]+>|[imsU]*(?:-[imsU]+)?:))
        |(?<close>\))
        |\(\?[imsU]*(?:-[imsU]+)?\)
        |(?<repeat>[*+?]|\{(?<count>0|[1-9][0-9]*)\})\??(?!(?&repeat))
        |\\\\Q(?<quoted>.*?)(?:\\\\E|$)
        |\\\\(?:[AbBz]|(?<escape>[dDsSwWafnrtv]|0[0-7]{0,2}|[1-7][0-7]{1,2}|x(?:[0-9A-Fa-f]{2}|\{[0-9A-Fa-f]+\})
            |[pP](?:[CLMNPSZ]|\{\^?(?:C[cfos]?|L[lmotu]?|M[cen]?|N[dlo]?|P[cdefios]?|S[ckmo]?|Z[lps]?)\})
            |[^0-9A-Za-z\x{80}-\x{10ffff}]))
        |\[\^?+\]?+(?:[^\]\\\\[]|\[:\^?[a-z]+:\]|\[(?!:)|\\\\(?&escape))*+\]
        |(?!(?&repeat))[^()\\\\[]
        /Asxu';

    /**
     * {@inheritdoc}
     */
    public function getValidators()
    {
        $validators = parent::getValidators();

        if ($this->internalValue != null) {
            $validators[] = new CallbackValidator(["callback" => function ($data) {
                foreach ($this->iterateInput((string)$data) as $entry) {
                    if (!self::isGoRegex(substr(trim($entry), 1, -1))) {
                        return [gettext('Enter each pattern in Go syntax, without lookaround or backreferences.')];
                    }
                }
                return [];
            }
            ]);
        }

        return $validators;
    }

    /**
     * Would Go's RE2 compile this pattern? Each element has to be one Go knows, and counts to multiply to
     * 1000 at most where groups nest; PCRE, which reads those elements alike, checks how they fit together.
     */
    private static function isGoRegex($pattern)
    {
        /* as Blocky trims it */
        $pattern = preg_replace('/^\s+|\s+$/Du', '', $pattern);
        if ($pattern === null) {
            return false; /* not UTF-8 */
        }
        $count = 1;
        $groups = [1]; /* the highest count in each open group */
        for ($pos = 0; $pos < strlen($pattern); $pos += strlen($element[0])) {
            if (!preg_match(self::GO_ELEMENT, $pattern, $element, PREG_UNMATCHED_AS_NULL, $pos)) {
                return false;
            }
            if ($element['open'] !== null) {
                $groups[] = $count = 1;
            } elseif ($element['close'] !== null) {
                $count = array_pop($groups);
            } elseif ($element['count'] !== null) {
                $count *= (int)$element['count'];
            } elseif ($element['repeat'] === null && $element['quoted'] !== '') {
                /* an empty \Q\E adds nothing, so a count after it repeats what came before */
                $count = 1;
            }
            if ($count > 1000 || !$groups) {
                return false;
            }
            $groups[] = max(array_pop($groups), $count);
        }
        /* PCRE refuses a bare hyphen after a class such as \w, which Go takes */
        $pattern = preg_replace('/(?<!\\\\)(\\\\[dDsSwW])-/', '$1\\-', $pattern);
        /* a delimiter no setting can hold, as they refuse control characters */
        return @preg_match("\x01{$pattern}\x01u", '') !== false;
    }
}
