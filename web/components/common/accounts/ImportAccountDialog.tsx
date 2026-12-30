'use client';

import {useEffect, useState} from 'react';
import {AlertTriangle, CheckCircle2, Download, Loader2, Upload} from 'lucide-react';
import {accountApi, errText} from '@/lib/api';
import {useT} from '@/lib/i18n/provider';
import {useRealm} from '@/lib/realm-context';
import {notify} from '@/lib/toast';
import {Button} from '@/components/ui/button';
import {Input} from '@/components/ui/input';
import {Label} from '@/components/ui/label';
import {Textarea} from '@/components/ui/textarea';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/animate-ui/radix/dialog';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';

/** 上传文件的大小上限（后端上限 2 MB，这里提前拦，省一次往返）。 */
const MAX_IMPORT_BYTES = 2 * 1024 * 1024;

type Phase = 'idle' | 'busy' | 'done';

type ImportedRow = {
  uid: string;
  nickname: string;
  updated: boolean;
  revived?: boolean;
  realm: string;
};

type FailedRow = {uid: string; nickname: string; error: string};

/**
 * 「导入 Token」弹窗：用一条有效 accessToken 添加账号，不扫码。
 *
 * 为什么需要：凭据本来就在用户本机（WorkBuddy 桌面端 / WorkDaddy 这类工具都会
 * 存登录态，后者还能整份导出）。账号在别处已经登录过，再让他扫一遍码没有意义。
 *
 * 界面只要求**必要数据**：一条 accessToken（可选 refreshToken）。uid / 昵称 /
 * 有效期 / 版本全部由后端向上游核实，所以这里连「填 uid」的输入框都不给——
 * 给了反而让用户以为不填不行。
 *
 * 「从文件导入」是同一能力的另一个入口：直接选第三方导出的账号 JSON 即可，
 * 后端会忽略其中用不上的字段（exportType / uin / phoneNumber / scope…）。
 * 文件只在浏览器本地读成文本，**不上传文件本身**。
 */
export function ImportAccountDialog({
  open,
  onOpenChange,
  onSuccess,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  onSuccess?: () => void;
}) {
  const t = useT();
  const {realm} = useRealm();
  const [accessToken, setAccessToken] = useState('');
  const [refreshToken, setRefreshToken] = useState('');
  /** 粘贴的大段文本（导出 JSON / auth 文件 / 裸令牌） */
  const [text, setText] = useState('');
  /** 选择的文件：只保留文件名/大小/内容，**不把全文塞进输入框**（5 KB 的 JSON 会把弹窗撑爆，用户也不看它） */
  const [filePick, setFilePick] = useState<{name: string; size: number; content: string} | null>(null);
  /** 版本：默认跟随全站切换；留空表示「按令牌 issuer 自动判断」 */
  const [realmOverride, setRealmOverride] = useState<'auto' | 'cn' | 'global'>('auto');
  const [phase, setPhase] = useState<Phase>('idle');
  const [message, setMessage] = useState('');
  const [imported, setImported] = useState<ImportedRow[]>([]);
  const [failed, setFailed] = useState<FailedRow[]>([]);

  // 每次打开都从干净状态开始：上一次的令牌绝不能默默带到下一次（与扫码弹窗
  // 重置代理输入同一理由）。
  useEffect(() => {
    if (!open) return;
    setAccessToken('');
    setRefreshToken('');
    setText('');
    setFilePick(null);
    setRealmOverride('auto');
    setPhase('idle');
    setMessage('');
    setImported([]);
    setFailed([]);
  }, [open]);

  async function onPickFile(file: File | undefined) {
    if (!file) return;
    if (file.size > MAX_IMPORT_BYTES) {
      notify.err(t('importAccount.tooLarge'));
      return;
    }
    try {
      const content = await file.text();
      setFilePick({name: file.name, size: file.size, content});
      // 文件内容不再倒进输入框：用户不看它，长 JSON 还会把弹窗撑爆。
      setText('');
      // 文件导入时清掉手填的令牌：两者同传会让「用哪个」变得含糊，
      // 而后端的优先级是显式字段 > 文本，静默以手填为准反而更难排查。
      setAccessToken('');
      setRefreshToken('');
      setMessage(t('importAccount.fileLoaded', {name: file.name}));
      setPhase('idle');
    } catch (e) {
      notify.err(errText(e));
    }
  }

  async function submit() {
    const access = accessToken.trim();
    const refresh = refreshToken.trim();
    const body = (filePick?.content ?? text).trim();
    if (!access && !refresh && !body) {
      setPhase('idle');
      setMessage(t('importAccount.empty'));
      return;
    }
    setPhase('busy');
    setMessage(t('importAccount.importing'));
    setImported([]);
    setFailed([]);
    try {
      const res = await accountApi.importAccounts({
        // 显式字段优先；只填了文本时走 text 通道
        access_token: access || undefined,
        refresh_token: refresh || undefined,
        text: access || refresh ? undefined : body,
        realm: realmOverride === 'auto' ? undefined : realmOverride,
      });
      setImported(res.imported);
      setFailed(res.failed);
      setPhase('done');
      if (res.imported.length === 1) {
        const one = res.imported[0];
        const name = one.nickname || one.uid;
        setMessage(
          one.revived
            ? t('importAccount.successRevived', {name})
            : one.updated
              ? t('importAccount.successUpdated', {name})
              : t('importAccount.success', {name}),
        );
      } else {
        setMessage(t('importAccount.successBatch', {
          ok: res.imported.length, failed: res.failed.length,
        }));
      }
      if (res.imported.length) {
        notify.ok(t('importAccount.toastOk', {n: res.imported.length}));
        window.dispatchEvent(new Event('workbuddy-manager:accounts-changed'));
        onSuccess?.();
      } else {
        notify.err(t('importAccount.toastFailed'));
      }
    } catch (e) {
      setPhase('done');
      setMessage(errText(e));
      setFailed([]);
      setImported([]);
      notify.err(errText(e));
    }
  }

  const busy = phase === 'busy';
  const canSubmit = !busy
    && Boolean(accessToken.trim() || refreshToken.trim() || text.trim() || filePick);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-[460px]" showCloseButton>
        <DialogHeader>
          <DialogTitle>{t('importAccount.title')}</DialogTitle>
          <DialogDescription>{t('importAccount.desc')}</DialogDescription>
        </DialogHeader>

        <div className="flex w-full min-w-0 flex-col gap-3 px-6 pb-6">
          <div className="space-y-1.5">
            <Label htmlFor="import-access-token" className="text-[11px] text-muted-foreground">
              {t('importAccount.accessLabel')}
            </Label>
            <Input
              id="import-access-token"
              value={accessToken}
              onChange={(e) => setAccessToken(e.target.value)}
              placeholder={t('importAccount.accessPlaceholder')}
              className="h-9 rounded-xl font-mono text-[11px]"
              spellCheck={false}
              autoComplete="off"
              autoCapitalize="off"
            />
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="import-refresh-token" className="text-[11px] text-muted-foreground">
              {t('importAccount.refreshLabel')}
            </Label>
            <Input
              id="import-refresh-token"
              value={refreshToken}
              onChange={(e) => setRefreshToken(e.target.value)}
              placeholder={t('importAccount.refreshPlaceholder')}
              className="h-9 rounded-xl font-mono text-[11px]"
              spellCheck={false}
              autoComplete="off"
              autoCapitalize="off"
            />
            <p className="text-[10px] leading-4 text-muted-foreground">
              {t('importAccount.refreshHint')}
            </p>
          </div>

          <div className="flex items-center gap-3">
            <div className="h-px flex-1 bg-border" />
            <span className="text-[10px] text-muted-foreground">{t('importAccount.or')}</span>
            <div className="h-px flex-1 bg-border" />
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <Label htmlFor="import-text" className="text-[11px] text-muted-foreground">
                {t('importAccount.textLabel')}
              </Label>
              <label
                className="inline-flex cursor-pointer items-center gap-1 rounded-full px-2 py-0.5 text-[10px] text-muted-foreground hover:bg-muted hover:text-foreground"
                title={t('importAccount.fileHint')}
              >
                <Download className="h-3 w-3" />
                {t('importAccount.filePick')}
                <input
                  type="file"
                  accept=".json,.txt,application/json,text/plain"
                  className="hidden"
                  onChange={(e) => {
                    void onPickFile(e.target.files?.[0]);
                    // 允许重复选同一个文件（否则第二次选它不触发 change）
                    e.target.value = '';
                  }}
                />
              </label>
            </div>
            {filePick ? (
              <div className="flex items-center gap-2 rounded-xl border border-border/60 bg-muted/40 px-3 py-2 text-[11px]">
                <span className="min-w-0 flex-1 truncate font-mono" title={filePick.name}>
                  {filePick.name}
                </span>
                <span className="shrink-0 text-muted-foreground">
                  {(filePick.size / 1024).toFixed(1)} KB
                </span>
                <button
                  type="button"
                  className="shrink-0 rounded-full px-1.5 text-muted-foreground hover:bg-muted hover:text-foreground"
                  onClick={() => setFilePick(null)}
                >
                  {t('importAccount.fileRemove')}
                </button>
              </div>
            ) : (
              <Textarea
                id="import-text"
                rows={4}
                value={text}
                onChange={(e) => setText(e.target.value)}
                placeholder={t('importAccount.textPlaceholder')}
                className="font-mono text-[11px]"
                spellCheck={false}
              />
            )}
            <p className="text-[10px] leading-4 text-muted-foreground">
              {t('importAccount.textHint')}
            </p>
          </div>

          <div className="space-y-1.5">
            <Label className="text-[11px] text-muted-foreground">
              {t('importAccount.realmLabel')}
            </Label>
            <Select
              value={realmOverride}
              onValueChange={(v) => setRealmOverride(v as 'auto' | 'cn' | 'global')}
            >
              <SelectTrigger className="h-9 w-full rounded-xl text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="auto" className="text-xs">
                  {t('importAccount.realmAuto', {realm: realm})}
                </SelectItem>
                <SelectItem value="cn" className="text-xs">{t('realm.cn')}</SelectItem>
                <SelectItem value="global" className="text-xs">{t('realm.global')}</SelectItem>
              </SelectContent>
            </Select>
          </div>

          {(message || imported.length > 0 || failed.length > 0) && (
            <div
              className={
                'space-y-2 rounded-xl px-3 py-2 text-[11px] '
                + (imported.length && !failed.length
                  ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                  : imported.length
                    ? 'bg-amber-500/10 text-amber-700 dark:text-amber-400'
                    : 'bg-rose-500/10 text-rose-600 dark:text-rose-400')
              }
            >
              <div className="flex items-start gap-1.5">
                {busy ? (
                  <Loader2 className="mt-0.5 h-3.5 w-3.5 shrink-0 animate-spin" />
                ) : imported.length && !failed.length ? (
                  <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                ) : (
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                )}
                <span className="min-w-0 flex-1 break-words">{message}</span>
              </div>
              {imported.map((a) => (
                <div key={a.uid} className="truncate pl-5 opacity-90">
                  {t('importAccount.rowImported', {
                    name: a.nickname || a.uid, realm: a.realm,
                  })}
                </div>
              ))}
              {failed.map((f, i) => (
                <div key={`${f.uid}-${i}`} className="break-words pl-5 opacity-90">
                  {t('importAccount.rowFailed', {
                    name: f.nickname || f.uid || t('accounts.unnamed'),
                    error: f.error,
                  })}
                </div>
              ))}
            </div>
          )}

          <DialogFooter className="mt-1 flex-row justify-end gap-2 px-0 pb-0">
            <Button
              variant="outline"
              className="rounded-full"
              onClick={() => onOpenChange(false)}
            >
              {imported.length ? t('common.close') : t('common.cancel')}
            </Button>
            <Button className="rounded-full" onClick={submit} disabled={!canSubmit}>
              {busy ? <Loader2 className="animate-spin" /> : <Upload />}
              {busy ? t('importAccount.importingShort') : t('importAccount.submit')}
            </Button>
          </DialogFooter>
        </div>
      </DialogContent>
    </Dialog>
  );
}
