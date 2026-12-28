// Messages between the loader in the host page and the frame on the captcha host.

export interface HostMessage {
  sc: 1;
  type: 'start' | 'finish' | 'reset' | 'dismiss';
  action?: string;
  cdata?: string;
  behaviour?: unknown;
  artefacts?: string[];
  // True when the visitor caused this, by sending the form or through execute().
  // Only then may a task open on its own.
  user?: boolean;
  // On reset: the token expired, so the visitor is told why the check is back.
  expired?: boolean;
}

export interface FrameMessage {
  sc: 1;
  type: 'ready' | 'title' | 'size' | 'collect' | 'pow-ready' | 'token' | 'error' | 'overlay';
  token?: string;
  ttl?: number;
  code?: string;
  on?: boolean;
  dismissed?: boolean;
  page?: string;
  pageSri?: string;
  // With 'title': the frame's title in the widget's language.
  title?: string;
  // With 'size': the height the inline widget's content needs, in CSS pixels.
  h?: number;
}
