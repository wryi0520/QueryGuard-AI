import { SlidersHorizontal } from 'lucide-react';

export type ActiveView = 'workbench' | 'guide' | 'history';

interface HeaderProps {
  activeView: ActiveView;
  onChangeView: (view: ActiveView) => void;
  onOpenSettings: () => void;
}

const NAV_ITEMS: { id: ActiveView; label: string }[] = [
  { id: 'workbench', label: '진단 워크벤치' },
  { id: 'guide', label: '방어 원리' },
  { id: 'history', label: '진단 기록' },
];

export function Header({ activeView, onChangeView, onOpenSettings }: HeaderProps) {
  return (
    <header className="sticky top-0 z-30 h-16 border-b border-white/[0.08] bg-[#07080A]/90 backdrop-blur-md">
      <div className="mx-auto flex h-full max-w-[1440px] items-center justify-between gap-8 px-4 sm:px-6 lg:px-8">
        <button
          type="button"
          onClick={() => onChangeView('workbench')}
          className="text-lg font-bold tracking-[-0.03em] text-[#F5F6F8] whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-blue-400"
        >
          QueryGuard AI
        </button>

        <nav
          aria-label="주요 메뉴"
          className="hidden items-center gap-7 sm:flex"
        >
          {NAV_ITEMS.map((item) => {
            const isActive = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onChangeView(item.id)}
                className={`relative py-1 text-sm font-medium transition-colors duration-150 whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-blue-400 ${
                  isActive ? 'text-white' : 'text-zinc-400 hover:text-zinc-200'
                }`}
              >
                {item.label}
                {isActive && (
                  <span
                    aria-hidden="true"
                    className="absolute inset-x-0 -bottom-[21px] h-[2px] bg-white"
                  />
                )}
              </button>
            );
          })}
        </nav>

        <button
          type="button"
          onClick={onOpenSettings}
          className="inline-flex items-center gap-2 rounded-lg border border-white/[0.12] bg-white/[0.04] px-3.5 py-2 text-xs font-medium text-zinc-100 transition-colors duration-150 hover:bg-white/[0.09] whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-400"
        >
          <SlidersHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
          시연 설정
        </button>
      </div>
    </header>
  );
}
