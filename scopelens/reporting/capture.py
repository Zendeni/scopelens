"""Local authoring controls for the ScopeLens notes CSV."""
from __future__ import annotations


def render_capture() -> str:
    return '''<section class="section no-js-hide" id="capture-note" aria-labelledby="capture-title">
<div class="section-heading"><div><h2 id="capture-title">Field notes</h2>
<p>Record a fact from an artifact or your lab notes. Cite the file and record that support it.</p></div></div>
<div class="capture-panel">
<div class="capture-load">
<div><label for="capture-file">Continue an existing notes file</label>
<p>Open your workspace copy to include its rows in the next download.</p></div>
<input type="file" id="capture-file" accept=".csv,text/csv">
</div>
<form id="capture-form" autocomplete="off">
<div class="capture-grid">
<div><label for="capture-host">Host</label><input id="capture-host" name="host" required placeholder="IP address or hostname"></div>
<div><label for="capture-kind">Observation type</label><select id="capture-kind" name="kind">
<option value="os">Operating system</option><option value="user">User account</option>
<option value="application">Application</option><option value="configuration">Configuration</option>
<option value="device">Device</option><option value="network">Network membership</option></select></div>
<div><label for="capture-value">Observed value</label><input id="capture-value" name="value" required maxlength="2000" placeholder="e.g. Windows 11 Pro"></div>
<div><label for="capture-source">Source reference</label><input id="capture-source" name="source" required maxlength="2000" placeholder="e.g. system-info.txt, line 12"></div>
<div><label for="capture-detail">Detail <span>Optional</span></label><textarea id="capture-detail" name="detail" maxlength="2000" rows="2"></textarea></div>
<div><label for="capture-time">Time in the source <span>Optional</span></label>
<input id="capture-time" name="observed_at" placeholder="2026-10-04T08:30:00Z"><small>Include Z for UTC or the recorded UTC offset.</small></div>
</div>
<button type="submit" class="button capture-primary">Add note</button>
</form>
<div class="capture-draft">
<div class="capture-draft-heading"><h3>Notes to download <span id="capture-count">0</span></h3>
<button id="capture-download" type="button" class="button" disabled>Download CSV</button></div>
<p id="capture-existing" hidden><strong>This report already contains field notes.</strong>
Open the original CSV above to include those rows before replacing your workspace copy.</p>
<p id="capture-save-help">Save the download over the notes file you opened, or start a new
<code>evidence/scopelens-notes.csv</code> in your workspace. Run <code>scopelens review</code>
with your workspace path to update the map in the next report.</p>
<p id="capture-status" role="status" aria-live="polite"></p>
<ul id="capture-list" aria-label="Notes in download"></ul>
<div id="capture-paging" hidden><button type="button" class="button" id="capture-newer">Newer notes</button>
<span id="capture-range"></span><button type="button" class="button" id="capture-older">Older notes</button></div>
</div></div></section>'''
