# Copyright (c) 2026 Broadcom. All Rights Reserved.
# Broadcom Confidential. The term "Broadcom" refers to Broadcom Inc.
# and/or its subsidiaries.
#
# =============================================================================
#
# SOFTWARE LICENSE AGREEMENT
#
# Copyright (c) CA, Inc. All rights reserved.
#
# You are hereby granted a non-exclusive, worldwide, royalty-free license
# under CA, Inc.'s copyrights to use, copy, modify, and distribute this
# software in source code or binary form for use in connection with CA, Inc.
# products.
#
# This copyright notice shall be included in all copies or substantial
# portions of the software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
# FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
# IN THE SOFTWARE.
#
"""Bound connection admission and aggregate authentication failures before persistence."""
import threading
import time
from http.server import ThreadingHTTPServer


class RejectionBudget:
    def __init__(self, clock=time.monotonic, limit=5, interval=60):
        self.clock, self.limit, self.interval = clock, limit, interval
        self.lock = threading.Lock()
        self.started = None
        self.count = 0

    def reject(self):
        with self.lock:
            now = self.clock()
            summary = None
            if self.started is None or now - self.started >= self.interval:
                summary = self.count
                self.started, self.count = now, 0
            self.count += 1
            return self.count <= self.limit, summary


class BoundedHTTPServer(ThreadingHTTPServer):
    max_connections = 32
    request_queue_size = 32

    def __init__(self, *args, **kwargs):
        self.connection_slots = threading.BoundedSemaphore(self.max_connections)
        self.rejection_budget = RejectionBudget()
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self.connection_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.connection_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.connection_slots.release()
