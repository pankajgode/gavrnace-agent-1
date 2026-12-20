(function() {
  if (window.__guardian_page_injected) return;
  window.__guardian_page_injected = true;

  // Track active MediaStreamTracks and associate tracks/streams/videos with sensor ('camera' | 'mic' | 'screen')
  const activeTracks = new Set();
  const trackSensorMap = new WeakMap();
  const streamSensorMap = new WeakMap();
  const videoSensorMap = new WeakMap();
  const taintedCanvases = new WeakSet();
  const lastFrameEmit = {};

  function hasVisibleVideoUI(specificVideo) {
    try {
      const candidates = specificVideo ? [specificVideo] : Array.from(document.querySelectorAll('video'));
      for (const v of candidates) {
        if (!v || !v.isConnected) continue;
        const st = window.getComputedStyle ? window.getComputedStyle(v) : null;
        if (st && (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity || '1') === 0)) {
          continue;
        }
        const rect = v.getBoundingClientRect ? v.getBoundingClientRect() : null;
        if (rect && rect.width > 1 && rect.height > 1) {
          return true;
        }
      }
      return false;
    } catch (e) {
      return true;
    }
  }

  function emitSensorEvent(sensor, event, meta, throttleMs = 0) {
    try {
      if (throttleMs > 0) {
        const key = `${sensor}:${event}:${(meta && meta.via) || ''}`;
        const now = Date.now();
        if (lastFrameEmit[key] && (now - lastFrameEmit[key]) < throttleMs) {
          return;
        }
        lastFrameEmit[key] = now;
      }
      window.postMessage({
        source: 'GUARDIAN_SENTINEL_EVENT',
        kind: 'SENSOR_EVENT',
        sensor: sensor,
        event: event,
        meta: meta || {},
        ts: new Date().toISOString()
      }, '*');
    } catch (err) {}
  }

  function registerStreamTracks(stream, defaultSensor) {
    if (!stream || typeof stream.getTracks !== 'function') return;
    streamSensorMap.set(stream, defaultSensor);
    try {
      for (const track of stream.getTracks()) {
        activeTracks.add(track);
        let tSensor = defaultSensor;
        if (defaultSensor !== 'screen') {
          tSensor = track.kind === 'audio' ? 'mic' : 'camera';
        }
        trackSensorMap.set(track, tSensor);
      }
    } catch (e) {}
  }

  function activeVideoOrScreenSensor() {
    for (const t of activeTracks) {
      if (t.readyState === 'live') {
        const s = trackSensorMap.get(t);
        if (s === 'camera' || s === 'screen') return s;
      }
    }
    return 'camera';
  }

  // Listen for Guardian proactive stop commands from content.js
  window.addEventListener('message', (event) => {
    if (event.source !== window || !event.data || event.data.source !== 'GUARDIAN_CONTROL_COMMAND') {
      return;
    }
    if (event.data.command === 'STOP_MEDIA_TRACKS') {
      for (const track of Array.from(activeTracks)) {
        try {
          track.stop();
        } catch (e) {}
      }
    }
  });

  // 1. navigator.mediaDevices.getUserMedia & getDisplayMedia
  if (navigator.mediaDevices) {
    if (navigator.mediaDevices.getUserMedia) {
      const origGUM = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
      navigator.mediaDevices.getUserMedia = function(constraints) {
        const hasVideo = !!(constraints && (constraints.video === true || typeof constraints.video === 'object'));
        const hasAudio = !!(constraints && (constraints.audio === true || typeof constraints.audio === 'object'));
        if (hasVideo) {
          emitSensorEvent('camera', 'stream_start', { via: 'getUserMedia', audio: hasAudio });
        }
        if (hasAudio) {
          emitSensorEvent('mic', 'stream_start', { via: 'getUserMedia', video: hasVideo });
        }
        return Promise.resolve(origGUM.apply(this, arguments)).then((stream) => {
          registerStreamTracks(stream, hasVideo ? 'camera' : 'mic');
          return stream;
        });
      };
    }

    if (navigator.mediaDevices.getDisplayMedia) {
      const origGDM = navigator.mediaDevices.getDisplayMedia.bind(navigator.mediaDevices);
      navigator.mediaDevices.getDisplayMedia = function(constraints) {
        emitSensorEvent('screen', 'stream_start', { via: 'getDisplayMedia' });
        return Promise.resolve(origGDM.apply(this, arguments)).then((stream) => {
          registerStreamTracks(stream, 'screen');
          return stream;
        });
      };
    }
  }

  // 2. MediaStreamTrack.prototype.stop & MediaStreamTrack.prototype.enabled
  if (typeof MediaStreamTrack !== 'undefined' && MediaStreamTrack.prototype) {
    const origStop = MediaStreamTrack.prototype.stop;
    MediaStreamTrack.prototype.stop = function() {
      try {
        const sensor = trackSensorMap.get(this) || (this.kind === 'audio' ? 'mic' : 'camera');
        activeTracks.delete(this);
        emitSensorEvent(sensor, 'stream_stop', { via: 'track.stop', kind: this.kind, label: this.label || '' });
      } catch (e) {}
      return origStop.apply(this, arguments);
    };

    const enabledDesc = Object.getOwnPropertyDescriptor(MediaStreamTrack.prototype, 'enabled');
    if (enabledDesc && enabledDesc.get && enabledDesc.set) {
      Object.defineProperty(MediaStreamTrack.prototype, 'enabled', {
        configurable: true,
        enumerable: enabledDesc.enumerable,
        get: function() {
          return enabledDesc.get.call(this);
        },
        set: function(val) {
          try {
            const prev = enabledDesc.get.call(this);
            const nextVal = Boolean(val);
            if (prev !== nextVal) {
              const sensor = trackSensorMap.get(this) || (this.kind === 'audio' ? 'mic' : 'camera');
              emitSensorEvent(
                sensor,
                nextVal ? 'track_enabled' : 'track_disabled',
                { via: 'track.enabled', kind: this.kind, enabled: nextVal }
              );
            }
          } catch (e) {}
          return enabledDesc.set.call(this, val);
        }
      });
    }
  }

  // 3. HTMLMediaElement / HTMLVideoElement srcObject attachment
  if (typeof HTMLMediaElement !== 'undefined' && HTMLMediaElement.prototype) {
    const srcObjDesc = Object.getOwnPropertyDescriptor(HTMLMediaElement.prototype, 'srcObject');
    if (srcObjDesc && srcObjDesc.get && srcObjDesc.set) {
      Object.defineProperty(HTMLMediaElement.prototype, 'srcObject', {
        configurable: true,
        enumerable: srcObjDesc.enumerable,
        get: function() {
          return srcObjDesc.get.call(this);
        },
        set: function(stream) {
          try {
            if (stream && typeof MediaStream !== 'undefined' && stream instanceof MediaStream) {
              let sensor = streamSensorMap.get(stream);
              if (!sensor) {
                sensor = (stream.getVideoTracks && stream.getVideoTracks().length > 0) ? 'camera' : 'mic';
              }
              videoSensorMap.set(this, sensor);
              registerStreamTracks(stream, sensor);
              emitSensorEvent(sensor, 'stream_start', {
                via: 'video.srcObject',
                tag: (this.tagName || '').toLowerCase()
              });
            }
          } catch (e) {}
          return srcObjDesc.set.call(this, stream);
        }
      });
    }
  }

  // 4. Frame capture detection: canvas.drawImage(video), toDataURL, toBlob, createImageBitmap(video), ImageCapture
  if (typeof CanvasRenderingContext2D !== 'undefined' && CanvasRenderingContext2D.prototype) {
    const origDrawImage = CanvasRenderingContext2D.prototype.drawImage;
    CanvasRenderingContext2D.prototype.drawImage = function(image) {
      try {
        if (typeof HTMLVideoElement !== 'undefined' && image instanceof HTMLVideoElement) {
          if (this.canvas) taintedCanvases.add(this.canvas);
          const sensor = videoSensorMap.get(image) || activeVideoOrScreenSensor();
          emitSensorEvent(sensor, 'frame_capture', { via: 'canvas.drawImage', visible_ui: hasVisibleVideoUI(image) }, 1000);
        }
      } catch (e) {}
      return origDrawImage.apply(this, arguments);
    };
  }

  if (typeof HTMLCanvasElement !== 'undefined' && HTMLCanvasElement.prototype) {
    const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
    HTMLCanvasElement.prototype.toDataURL = function() {
      try {
        if (taintedCanvases.has(this) || activeTracks.size > 0) {
          const sensor = activeVideoOrScreenSensor();
          emitSensorEvent(sensor, 'frame_capture', { via: 'canvas.toDataURL', visible_ui: hasVisibleVideoUI(null) }, 1000);
        }
      } catch (e) {}
      return origToDataURL.apply(this, arguments);
    };

    const origToBlob = HTMLCanvasElement.prototype.toBlob;
    if (origToBlob) {
      HTMLCanvasElement.prototype.toBlob = function() {
        try {
          if (taintedCanvases.has(this) || activeTracks.size > 0) {
            const sensor = activeVideoOrScreenSensor();
            emitSensorEvent(sensor, 'frame_capture', { via: 'canvas.toBlob', visible_ui: hasVisibleVideoUI(null) }, 1000);
          }
        } catch (e) {}
        return origToBlob.apply(this, arguments);
      };
    }
  }

  if (typeof window.createImageBitmap === 'function') {
    const origCIB = window.createImageBitmap.bind(window);
    window.createImageBitmap = function(image) {
      try {
        const isVideo = typeof HTMLVideoElement !== 'undefined' && image instanceof HTMLVideoElement;
        const isTaintedCanvas = typeof HTMLCanvasElement !== 'undefined' && image instanceof HTMLCanvasElement && taintedCanvases.has(image);
        if (isVideo || isTaintedCanvas) {
          const sensor = (isVideo && videoSensorMap.get(image)) || activeVideoOrScreenSensor();
          emitSensorEvent(sensor, 'frame_capture', { via: 'createImageBitmap', visible_ui: hasVisibleVideoUI(isVideo ? image : null) }, 1000);
        }
      } catch (e) {}
      return origCIB.apply(this, arguments);
    };
  }

  if (typeof window.ImageCapture !== 'undefined' && window.ImageCapture.prototype) {
    const icProto = window.ImageCapture.prototype;
    if (icProto.grabFrame) {
      const origGrabFrame = icProto.grabFrame;
      icProto.grabFrame = function() {
        try {
          const sensor = (this.track && trackSensorMap.get(this.track)) || 'camera';
          emitSensorEvent(sensor, 'frame_capture', { via: 'ImageCapture.grabFrame', visible_ui: hasVisibleVideoUI(null) }, 1000);
        } catch (e) {}
        return origGrabFrame.apply(this, arguments);
      };
    }
    if (icProto.takePhoto) {
      const origTakePhoto = icProto.takePhoto;
      icProto.takePhoto = function() {
        try {
          const sensor = (this.track && trackSensorMap.get(this.track)) || 'camera';
          emitSensorEvent(sensor, 'frame_capture', { via: 'ImageCapture.takePhoto', visible_ui: hasVisibleVideoUI(null) }, 1000);
        } catch (e) {}
        return origTakePhoto.apply(this, arguments);
      };
    }
  }

  // 5. Permissions query (camera / microphone / display-capture)
  if (navigator.permissions && navigator.permissions.query) {
    const origPermQuery = navigator.permissions.query.bind(navigator.permissions);
    navigator.permissions.query = function(desc) {
      return Promise.resolve(origPermQuery.apply(this, arguments)).then((status) => {
        try {
          const name = desc && desc.name ? String(desc.name).toLowerCase() : '';
          if ((name === 'camera' || name === 'microphone') && status && status.state === 'granted') {
            emitSensorEvent(name === 'microphone' ? 'mic' : 'camera', 'permission_granted', { via: 'permissions.query' });
          }
        } catch (e) {}
        return status;
      });
    };
  }

  // 6. Clipboard API hooks
  if (navigator.clipboard) {
    if (navigator.clipboard.readText) {
      const origReadText = navigator.clipboard.readText.bind(navigator.clipboard);
      navigator.clipboard.readText = function() {
        emitSensorEvent('clipboard', 'stream_start', { via: 'clipboard.readText' }, 1000);
        return origReadText.apply(this, arguments);
      };
    }
    if (navigator.clipboard.read) {
      const origRead = navigator.clipboard.read.bind(navigator.clipboard);
      navigator.clipboard.read = function() {
        emitSensorEvent('clipboard', 'stream_start', { via: 'clipboard.read' }, 1000);
        return origRead.apply(this, arguments);
      };
    }
  }

  // 7. File Guard (1.8): Hook URL.createObjectURL(Blob) and a[download] to scan first 4KB before download
  const blobMetaMap = new Map();
  const blockedBlobUrls = new Set();

  function _decodeHead4KB(buf) {
    try {
      return new TextDecoder('utf-8', { fatal: false }).decode(buf.slice(0, 4096));
    } catch (e) {
      return '';
    }
  }

  function _emitBlobScan(blobUrl, filename, headText, size, pendingDownloadAnchor = null) {
    window.postMessage({
      source: 'GUARDIAN_SENTINEL_EVENT',
      kind: 'BLOB_DOWNLOAD_SCAN',
      blob_url: blobUrl,
      filename: filename || 'download.bin',
      head_text: headText || '',
      size: size || 0
    }, '*');
    if (pendingDownloadAnchor) {
      pendingDownloadAnchor.__guardianPending = blobUrl;
    }
  }

  if (typeof URL !== 'undefined' && URL.createObjectURL) {
    const origCreateObjectURL = URL.createObjectURL.bind(URL);
    URL.createObjectURL = function(obj) {
      const createdUrl = origCreateObjectURL(obj);
      try {
        if (typeof Blob !== 'undefined' && obj instanceof Blob) {
          const fname = (typeof File !== 'undefined' && obj instanceof File) ? obj.name : '';
          const slice = obj.slice(0, 4096);
          slice.arrayBuffer().then((buf) => {
            const bytes = new Uint8Array(buf);
            const headText = _decodeHead4KB(buf);
            const isExecMagic = (
              (bytes.length >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a) || // MZ
              (bytes.length >= 4 && bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) // ELF
            );
            blobMetaMap.set(createdUrl, { filename: fname, headText, size: obj.size, isExecMagic });
            if (isExecMagic) {
              blockedBlobUrls.add(createdUrl);
            }
            _emitBlobScan(createdUrl, fname, headText, obj.size);
          }).catch(() => {});
        }
      } catch (e) {}
      return createdUrl;
    };
  }

  window.addEventListener('message', (event) => {
    if (event.source !== window || !event.data || event.data.source !== 'GUARDIAN_BLOB_VERDICT') {
      return;
    }
    const { blob_url, verdict } = event.data;
    if (blob_url && (verdict === 'quarantine' || verdict === 'block')) {
      blockedBlobUrls.add(blob_url);
    }
  });

  function _inspectDownloadAnchor(anchor, evt) {
    if (!anchor) return false;
    const href = anchor.getAttribute('href') || anchor.href || '';
    const dlName = anchor.getAttribute('download') || '';
    const lowerName = dlName.toLowerCase();
    const bannedExt = /\.(exe|scr|bat|cmd|ps1|vbs|jse?|wsf|hta|msi|pif|com)$/i;
    if (bannedExt.test(lowerName) || blockedBlobUrls.has(href)) {
      if (evt) {
        evt.preventDefault();
        evt.stopPropagation();
        evt.stopImmediatePropagation();
      }
      _emitBlobScan(href, dlName || 'blocked_download', (blobMetaMap.get(href) || {}).headText || '', (blobMetaMap.get(href) || {}).size || 0);
      return true;
    }
    if (href.startsWith('blob:') && blobMetaMap.has(href)) {
      const meta = blobMetaMap.get(href);
      _emitBlobScan(href, dlName || meta.filename || 'blob_download', meta.headText, meta.size);
    } else if (href.startsWith('data:')) {
      _emitBlobScan(href, dlName || 'data_download', href.slice(0, 4096), href.length);
    }
    return false;
  }

  document.addEventListener('click', (evt) => {
    const anchor = evt.target && evt.target.closest ? evt.target.closest('a[download]') : null;
    if (anchor) {
      _inspectDownloadAnchor(anchor, evt);
    }
  }, true);

  if (typeof HTMLAnchorElement !== 'undefined' && HTMLAnchorElement.prototype) {
    const origAnchorClick = HTMLAnchorElement.prototype.click;
    HTMLAnchorElement.prototype.click = function() {
      if (this.hasAttribute && this.hasAttribute('download')) {
        if (_inspectDownloadAnchor(this, null)) {
          return;
        }
      }
      return origAnchorClick.apply(this, arguments);
    };
  }
})();
