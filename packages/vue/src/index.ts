import { defineComponent, h, onBeforeUnmount, onMounted, ref, watch, type PropType } from 'vue';
import { loadSweetCaptcha, type RenderOptions, type SweetCaptchaApi } from '@sweetcaptcha/client';

type Widget = { api: SweetCaptchaApi; id: number };

/**
 * The widget as a Vue 3 component. Emits verify(token), expire, error(code),
 * timeout and load-error(error). Exposes execute(action?), reset() and
 * getResponse() through a template ref. Changing url, sitekey or a display
 * option replaces the widget.
 */
export const SweetCaptcha = defineComponent({
  name: 'SweetCaptcha',
  props: {
    url: { type: String, required: true },
    sitekey: { type: String, required: true },
    action: String,
    cdata: String,
    theme: String as PropType<RenderOptions['theme']>,
    size: String as PropType<RenderOptions['size']>,
    language: String,
    execution: String as PropType<RenderOptions['execution']>,
    appearance: String as PropType<RenderOptions['appearance']>,
    responseField: { type: Boolean, default: undefined },
    responseFieldName: String,
    refreshExpired: String as PropType<RenderOptions['refresh-expired']>,
    tabindex: Number,
    nonce: String,
  },
  emits: {
    verify: (token: string) => typeof token === 'string',
    expire: () => true,
    error: (code: string) => typeof code === 'string',
    timeout: () => true,
    'load-error': (e: Error) => e instanceof Error,
  },
  setup(props, { emit, expose }) {
    const host = ref<HTMLElement | null>(null);
    let widget: Widget | null = null;
    let ready: Promise<Widget> = Promise.reject(new Error('SweetCaptcha: not mounted'));
    ready.catch(() => undefined);
    let generation = 0;

    function options(): RenderOptions {
      const o: RenderOptions = {
        sitekey: props.sitekey,
        callback: (t) => emit('verify', t),
        'expired-callback': () => emit('expire'),
        'error-callback': (c) => emit('error', c),
        'timeout-callback': () => emit('timeout'),
      };
      const set = <K extends keyof RenderOptions>(k: K, v: RenderOptions[K] | undefined) => {
        if (v !== undefined) o[k] = v;
      };
      set('action', props.action);
      set('cdata', props.cdata);
      set('theme', props.theme);
      set('size', props.size);
      set('language', props.language);
      set('execution', props.execution);
      set('appearance', props.appearance);
      set('response-field', props.responseField);
      set('response-field-name', props.responseFieldName);
      set('refresh-expired', props.refreshExpired);
      set('tabindex', props.tabindex);
      return o;
    }

    function unmount(): void {
      generation++;
      const w = widget;
      widget = null;
      w?.api.remove(w.id);
    }

    function mount(): void {
      unmount();
      const mine = generation;
      ready = loadSweetCaptcha(props.nonce === undefined ? { url: props.url } : { url: props.url, nonce: props.nonce }).then((api) => {
        if (mine !== generation || !host.value) throw new Error('SweetCaptcha: widget was removed');
        widget = { api, id: api.render(host.value, options()) };
        return widget;
      });
      ready.catch((e: Error) => {
        if (mine === generation) emit('load-error', e);
      });
    }

    onMounted(mount);
    onBeforeUnmount(unmount);
    // Every prop is a widget option; any change renders a new widget.
    watch(() => ({ ...props }), mount);

    expose({
      async execute(action?: string): Promise<string> {
        const w = await ready;
        return w.api.execute(w.id, action === undefined ? undefined : { action });
      },
      reset(): void {
        if (widget) widget.api.reset(widget.id);
      },
      getResponse(): string {
        return widget ? widget.api.getResponse(widget.id) : '';
      },
    });

    return () => h('div', { ref: host });
  },
});

export default SweetCaptcha;
