import { Button as ButtonPrimitive } from '@base-ui/react/button'
import { cva, type VariantProps } from 'class-variance-authority'
import { cn } from 'cn'

const buttonVariants = cva(
  "group/button inline-flex shrink-0 items-center justify-center rounded-[8px] border border-transparent bg-clip-padding text-sm font-semibold whitespace-nowrap transition-all duration-150 outline-none select-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 active:not-aria-[haspopup]:scale-[0.98] disabled:pointer-events-none disabled:opacity-50 [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-[18px]",
  {
    variants: {
      variant: {
        default: 'bg-primary text-primary-foreground hover:bg-[var(--accent-hover)]',
        outline:
          'border-border bg-transparent text-foreground hover:bg-surface-elevated aria-expanded:bg-surface-elevated',
        secondary:
          'border-border bg-transparent text-foreground hover:bg-surface-elevated aria-expanded:bg-surface-elevated',
        ghost: 'hover:bg-surface-elevated hover:text-foreground',
        destructive:
          'border border-severity-critical-border bg-severity-critical-bg text-severity-critical hover:bg-severity-critical/25 focus-visible:ring-destructive/30',
        link: 'text-primary underline-offset-4 hover:underline',
      },
      size: {
        default: 'gap-2 px-4 py-[10px]',
        xs: "gap-1 rounded-[8px] px-2.5 py-1 text-xs [&_svg:not([class*='size-'])]:size-3.5",
        sm: "gap-1.5 rounded-[8px] px-3 py-2 text-[13px] [&_svg:not([class*='size-'])]:size-4",
        lg: 'gap-2 rounded-[8px] px-5 py-3',
        icon: 'size-9',
        'icon-xs': "size-7 rounded-[8px] [&_svg:not([class*='size-'])]:size-3.5",
        'icon-sm': 'size-8 rounded-[8px]',
        'icon-lg': 'size-10',
      },
    },
    defaultVariants: {
      variant: 'default',
      size: 'default',
    },
  },
)

function Button({
  className,
  variant = 'default',
  size = 'default',
  ...props
}: ButtonPrimitive.Props & VariantProps<typeof buttonVariants>) {
  return (
    <ButtonPrimitive
      data-slot="button"
      className={cn(buttonVariants({ variant, size, className }))}
      {...props}
    />
  )
}

export { Button, buttonVariants }
