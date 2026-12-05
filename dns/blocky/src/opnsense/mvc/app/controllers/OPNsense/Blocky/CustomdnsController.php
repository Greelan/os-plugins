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

namespace OPNsense\Blocky;

class CustomdnsController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        $this->view->customdnsForm = $this->getForm("customdnssettings");
        $this->view->formDialogCustomdns = $this->getForm("dialogCustomdns");
        $this->view->formGridCustomdns = $this->getFormGrid("dialogCustomdns", "customdns_grid");
        $this->view->formDialogClientprofile = $this->getForm("dialogClientprofile");
        $this->view->formGridClientprofile = $this->getFormGrid("dialogClientprofile", "clientprofiles_grid");
        $this->view->formDialogCustomdnsrewrite = $this->getForm("dialogCustomdnsrewrite");
        $this->view->formGridCustomdnsrewrite = $this->getFormGrid("dialogCustomdnsrewrite", "customdnsrewrite_grid");
        $this->view->pick('OPNsense/Blocky/customdns');
    }
}
