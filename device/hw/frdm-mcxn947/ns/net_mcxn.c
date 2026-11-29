/* wolfOTA-Core on FRDM-MCXN947: wolfIP on the MCX ENET (RMII, LAN8741 PHY),
 * polled (no interrupts: the ENET IRQ would have to be routed to the
 * non-secure world), SysTick millisecond clock, WFI idle. */
#include "fsl_common.h"
#include "fsl_enet.h"
#include "fsl_phy.h"
#include "fsl_phylan8741.h"
#include "pin_mux.h"

#include "wolfip.h"
#include "o4d_net.h"

#include <stdio.h>
#include <string.h>

#define ENET            ENET0
#define PHY_ADDR        0x00U
#define ENET_REF_CLK_HZ 50000000U          /* RMII reference clock from the PHY */
#define ENET_ALIGN(x, a) (((unsigned int)(x) + ((a) - 1U)) & ~((unsigned int)(a) - 1U))
#define RXBD_NUM        4
#define TXBD_NUM        4
#define RXBUF_SIZE      ENET_ALIGN(ENET_FRAME_MAX_FRAMELEN, ENET_BUFF_ALIGNMENT)
#define TXBUF_SIZE      ENET_ALIGN(ENET_FRAME_MAX_FRAMELEN, ENET_BUFF_ALIGNMENT)

static enet_rx_bd_struct_t rx_bd[RXBD_NUM] __attribute__((aligned(ENET_BUFF_ALIGNMENT)));
static enet_tx_bd_struct_t tx_bd[TXBD_NUM] __attribute__((aligned(ENET_BUFF_ALIGNMENT)));
static uint8_t rx_buf[RXBD_NUM][RXBUF_SIZE] __attribute__((aligned(ENET_BUFF_ALIGNMENT)));
static uint8_t tx_buf[TXBD_NUM][TXBUF_SIZE] __attribute__((aligned(ENET_BUFF_ALIGNMENT)));
static uint32_t rx_buf_addr[RXBD_NUM];
static enet_tx_reclaim_info_t tx_dirty[TXBD_NUM];
static volatile uint8_t tx_busy[TXBD_NUM];
static enet_handle_t handle;
static phy_handle_t phy;
static phy_lan8741_resource_t phy_res;
static int link_up;

/* ---- clock ---------------------------------------------------------------- */

static volatile uint64_t g_ms;

void isr_systick(void)          /* SysTick_Handler (APP_HAS_SYSTICK) */
{
    g_ms++;
}

uint64_t o4d_now_ms(void)
{
    uint64_t t;
    __disable_irq();
    t = g_ms;
    __enable_irq();
    return t;
}

void o4d_clock_init(void)
{
    SysTick_Config(SystemCoreClock / 1000U);
}

/* ---- PHY / MDIO ----------------------------------------------------------- */

static status_t mdio_write(uint8_t a, uint8_t r, uint16_t d) { return ENET_MDIOWrite(ENET, a, r, d); }
static status_t mdio_read(uint8_t a, uint8_t r, uint16_t* d)  { return ENET_MDIORead(ENET, a, r, d); }

/* ---- wolfIP link layer ---------------------------------------------------- */

static void tx_reclaim_cb(ENET_Type* base, enet_handle_t* h, enet_event_t ev, uint8_t ch,
                          enet_tx_reclaim_info_t* info, void* param)
{
    (void)base; (void)h; (void)ch; (void)param;
    if (ev == kENET_TxIntEvent && info != NULL && info->context != NULL)
        *(volatile uint8_t*)info->context = 0;
}

static void link_check(void)
{
    bool up = false;
    if (PHY_GetLinkStatus(&phy, &up) == kStatus_Success && (int)up != link_up) {
        link_up = up;
        printf("[net] Ethernet link %s\n", up ? "up" : "down");
    }
}

static int eth_poll(struct wolfIP_ll_dev* ll, void* buf, uint32_t len)
{
    uint32_t n = 0;
    status_t st;
    static uint64_t next_link;

    (void)ll;
    ENET_ReclaimTxDescriptor(ENET, &handle, 0);
    if (o4d_now_ms() >= next_link) {
        next_link = o4d_now_ms() + 500;
        link_check();
    }
    st = ENET_GetRxFrameSize(ENET, &handle, &n, 0);
    if (st == kStatus_Success && n > 0) {
        if (n > len) {
            ENET_ReadFrame(ENET, &handle, NULL, 0, 0, NULL);    /* drop */
            return 0;
        }
        if (ENET_ReadFrame(ENET, &handle, buf, n, 0, NULL) == kStatus_Success)
            return (int)n;
        return 0;
    }
    if (st == kStatus_ENET_RxFrameError)
        ENET_ReadFrame(ENET, &handle, NULL, 0, 0, NULL);
    return 0;
}

static int eth_send(struct wolfIP_ll_dev* ll, void* buf, uint32_t len)
{
    enet_buffer_struct_t b;
    enet_tx_frame_struct_t f;
    int i;

    (void)ll;
    if (len > TXBUF_SIZE || !link_up)
        return -1;
    ENET_ReclaimTxDescriptor(ENET, &handle, 0);
    for (i = 0; i < TXBD_NUM && tx_busy[i]; i++)
        ;
    if (i == TXBD_NUM)
        return -1;                       /* all buffers in flight */
    memcpy(tx_buf[i], buf, len);
    memset(&f, 0, sizeof(f));
    b.buffer = tx_buf[i];
    b.length = (uint16_t)len;
    f.txBuffArray = &b;
    f.txBuffNum = 1;
    f.txConfig.intEnable = true;
    f.context = (void*)&tx_busy[i];
    tx_busy[i] = 1;
    if (ENET_SendFrame(ENET, &handle, &f, 0) != kStatus_Success) {
        tx_busy[i] = 0;
        return -1;
    }
    return (int)len;
}

/* locally administered MAC from the device id (board.c, from the DeviceID
 * certificate) */
extern const char* o4d_board_device_id(void);

static void make_mac(uint8_t mac[6])
{
    const char* id = o4d_board_device_id();
    uint32_t h = 2166136261u;
    while (id != NULL && *id)
        h = (h ^ (uint8_t)*id++) * 16777619u;
    mac[0] = 0x02; mac[1] = 0x0F; mac[2] = (uint8_t)(h >> 24);
    mac[3] = (uint8_t)(h >> 16); mac[4] = (uint8_t)(h >> 8); mac[5] = (uint8_t)h;
}

int o4d_net_platform_init(struct wolfIP* stack)
{
    struct wolfIP_ll_dev* ll = wolfIP_getdev(stack);
    phy_config_t pc;
    enet_config_t ec;
    phy_speed_t speed = kPHY_Speed100M;
    phy_duplex_t duplex = kPHY_FullDuplex;
    bool autoneg = false;
    uint64_t until;
    int i;
    enet_buffer_config_t bc = {
        RXBD_NUM, TXBD_NUM, &tx_bd[0], &tx_bd[0], &tx_dirty[0],
        &rx_bd[0], &rx_bd[RXBD_NUM], &rx_buf_addr[0], RXBUF_SIZE,
    };

    if (ll == NULL)
        return -1;
    for (i = 0; i < RXBD_NUM; i++)
        rx_buf_addr[i] = (uint32_t)rx_buf[i];

    /* pins (RMII, MDIO, console), RMII clock from the PHY, ENET reset */
    BOARD_InitPins();
    CLOCK_AttachClk(kNONE_to_ENETRMII);
    CLOCK_EnableClock(kCLOCK_Enet);
    SYSCON0->PRESETCTRL2 = SYSCON_PRESETCTRL2_ENET_RST_MASK;
    SYSCON0->PRESETCTRL2 &= ~SYSCON_PRESETCTRL2_ENET_RST_MASK;
    ENET_SetSMI(ENET, CLOCK_GetCoreSysClkFreq());

    phy_res.read = mdio_read;
    phy_res.write = mdio_write;
    memset(&pc, 0, sizeof(pc));
    pc.phyAddr = PHY_ADDR;
    pc.ops = &phylan8741_ops;
    pc.resource = &phy_res;
    pc.autoNeg = true;
    if (PHY_Init(&phy, &pc) != kStatus_Success) {
        printf("[net] PHY (LAN8741) init failed\n");
        return -1;
    }
    /* wait a little for autonegotiation; the link is tracked in eth_poll */
    until = o4d_now_ms() + 4000;
    while (o4d_now_ms() < until) {
        bool up = false;
        PHY_GetAutoNegotiationStatus(&phy, &autoneg);
        PHY_GetLinkStatus(&phy, &up);
        if (autoneg && up) {
            link_up = 1;
            break;
        }
    }
    PHY_GetLinkSpeedDuplex(&phy, &speed, &duplex);

    make_mac(ll->mac);
    ENET_GetDefaultConfig(&ec);
    ec.miiSpeed = (enet_mii_speed_t)speed;
    ec.miiDuplex = (enet_mii_duplex_t)duplex;
    ENET_Init(ENET, &ec, ll->mac, ENET_REF_CLK_HZ);
    ENET_DescriptorInit(ENET, &ec, &bc);
    ENET_CreateHandler(ENET, &handle, &ec, &bc, tx_reclaim_cb, NULL);
    ENET_StartRxTx(ENET, 1, 1);

    strncpy(ll->ifname, "enet0", sizeof(ll->ifname) - 1);
    ll->poll = eth_poll;
    ll->send = eth_send;
    printf("[net] ENET RMII %s %s, MAC %02x:%02x:%02x:%02x:%02x:%02x, link %s\n",
           speed == kPHY_Speed100M ? "100M" : "10M",
           duplex == kPHY_FullDuplex ? "full" : "half",
           ll->mac[0], ll->mac[1], ll->mac[2], ll->mac[3], ll->mac[4], ll->mac[5],
           link_up ? "up" : "down (waiting)");
    return 0;
}

void o4d_net_platform_idle(int ms)
{
    /* the SysTick interrupt wakes the core every millisecond */
    (void)ms;
    __WFI();
}
