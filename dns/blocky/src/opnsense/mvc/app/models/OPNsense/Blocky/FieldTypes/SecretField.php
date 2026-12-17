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

use OPNsense\Base\FieldTypes\BaseField;
use OPNsense\Base\FieldTypes\UpdateOnlyTextField;
use OPNsense\Base\Validators\CallbackValidator;
use OPNsense\Blocky\Blocky;

/**
 * Class SecretField
 *
 * A write-only secret: an empty value keeps the saved one, as for UpdateOnlyTextField, and
 * CLEAR, which nobody can type, removes it. The page sends CLEAR for its Clear Saved Value link, so a
 * removal passes through the model's validation like any other change. Blocky reads a secret from the
 * file a file: value names, as root, so that is one in the plugin's own directory.
 *
 * @package OPNsense\Blocky\FieldTypes
 */
class SecretField extends UpdateOnlyTextField
{
    public const CLEAR = "\0";

    /**
     * {@inheritdoc}
     */
    public function setValue($value)
    {
        if ($value === self::CLEAR) {
            BaseField::setValue('');
            return;
        }
        parent::setValue($value);
    }

    /**
     * {@inheritdoc}
     */
    public function getValidators()
    {
        $validators = parent::getValidators();

        if ($this->internalValue != null) {
            /* the stored value: core before 26.1.8 passes a write-only field's empty text */
            $validators[] = new CallbackValidator(["callback" => function () {
                if (!Blocky::isAllowedSecret($this->internalValue)) {
                    return [gettext('A file: value must name a file in /usr/local/etc/blocky/secrets.')];
                }
                return [];
            }
            ]);
        }

        return $validators;
    }
}
