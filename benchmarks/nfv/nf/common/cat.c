#include <pqos.h>
#include <rte_common.h>
#include <rte_lcore.h>
#include <sched.h>

#include "common.h"

#define RTE_LOGTYPE_CAT RTE_LOGTYPE_USER1

static const struct pqos_cap *cap;
static const struct pqos_cpuinfo *cpuinfo;
static const struct pqos_capability *capability;

static unsigned *sockets;
static unsigned socket_count;

static unsigned bits_count(uint64_t bitmask) {
    unsigned count = 0;
    for (; bitmask != 0; count++) bitmask &= bitmask - 1;
    return count;
}

/* Test if bitmask is contiguous */
int is_contiguous(uint64_t bitmask) {
    /* check if bitmask is contiguous */
    unsigned i = 0;
    unsigned j = 0;
    const unsigned max_idx = (sizeof(bitmask) * CHAR_BIT);

    if (bitmask == 0) return 0;

    for (i = 0; i < max_idx; i++) {
        if (((1ULL << i) & bitmask) != 0)
            j++;
        else if (j > 0)
            break;
    }

    if (bits_count(bitmask) != j) {
        RTE_LOG(INFO, CAT, "mask 0x%llx is not contiguous.\n",
                (unsigned long long)bitmask);
        return 0;
    }

    return 1;
}

/**
 * @brief Prints CAT configuration
 */
static void print_cat_config(void) {
    int ret = PQOS_RETVAL_OK;
    unsigned i = 0;

    for (i = 0; i < socket_count; i++) {
        struct pqos_l3ca tab[PQOS_MAX_L3CA_COS] = {{0}};
        unsigned num = 0;
        unsigned n = 0;

        ret = pqos_l3ca_get(sockets[i], PQOS_MAX_L3CA_COS, &num, tab);
        if (ret != PQOS_RETVAL_OK) {
            RTE_LOG(ERR, CAT, "Error retrieving COS!\n");
            return;
        }

        RTE_LOG(ERR, CAT, "COS definitions for Socket %u:\n", sockets[i]);

        for (n = 0; n < num; n++) {
            if (tab[n].cdp == 1) {
                RTE_LOG(INFO, CAT,
                        "COS: %u, cMASK: 0x%llx, "
                        "dMASK: 0x%llx\n",
                        tab[n].class_id,
                        (unsigned long long)tab[n].u.s.code_mask,
                        (unsigned long long)tab[n].u.s.data_mask);
            } else {
                RTE_LOG(INFO, CAT, "COS: %u, MASK: 0x%llx\n", tab[n].class_id,
                        (unsigned long long)tab[n].u.ways_mask);
            }
        }
    }

    for (i = 0; i < socket_count; i++) {
        unsigned int *lcores = NULL;
        unsigned lcount = 0;
        unsigned n = 0;

        lcores = pqos_cpu_get_cores(cpuinfo, sockets[i], &lcount);
        if (lcores == NULL || lcount == 0) {
            RTE_LOG(ERR, CAT, "Error retrieving core information!\n");
            return;
        }

        RTE_LOG(INFO, CAT, "CPU information for socket %u:\n", sockets[i]);
        for (n = 0; n < lcount; n++) {
            unsigned class_id = 0;
            ret = pqos_alloc_assoc_get(lcores[n], &class_id);
            if (ret == PQOS_RETVAL_OK)
                RTE_LOG(INFO, CAT, "CPU: %u, COS: %u\n", lcores[n], class_id);
            else
                RTE_LOG(ERR, CAT, "CPU: %u, ERROR\n", lcores[n]);
        }
        free(lcores);
    }
}

static void cat_fini(void) {
    int ret = 0;

    RTE_LOG(INFO, CAT, "Shutting down PQoS library...\n");

    /* deallocate all the resources */
    ret = pqos_fini();
    if (ret != PQOS_RETVAL_OK && ret != PQOS_RETVAL_INIT)
        RTE_LOG(ERR, CAT, "Error shutting down PQoS library!\n");

    cap = NULL;
    cpuinfo = NULL;
    capability = NULL;
    if (sockets != NULL) free(sockets);
    socket_count = 0;
}

void cat_exit(void) {
    unsigned i = 0, j = 0, cpu_id = 0;
    int ret = 0;

    /* if lib is not initialized, do nothing */
    if (cap == NULL && cpuinfo == NULL) return;

    RTE_LOG(INFO, CAT, "Reverting CAT configuration...\n");

    for (i = 0; i < l3cat_config_count; i++) {
        for (j = 0; j < cpuinfo->num_cores; j++) {
            cpu_id = cpuinfo->cores[j].lcore;
            if (CPU_ISSET(cpu_id, &l3cat_config[i].cpumask) == 0) continue;
            ret = pqos_alloc_assoc_set(cpu_id, 0);
            if (ret != PQOS_RETVAL_OK) {
                RTE_LOG(ERR, CAT,
                        "Failed to associate COS 0 to "
                        "cpu %u\n",
                        cpu_id);
            }
        }
    }

    cat_fini();
}

static int check_cpus(void) {
    unsigned i = 0, cpu_id = 0, cos_id = 0;
    int ret = 0;

    for (i = 0; i < l3cat_config_count; i++) {
        for (cpu_id = 0; cpu_id < RTE_MAX_LCORE; cpu_id++) {
            if (CPU_ISSET(cpu_id, &l3cat_config[i].cpumask) != 0) {
                ret = pqos_cpu_check_core(cpuinfo, cpu_id);
                if (ret != PQOS_RETVAL_OK) {
                    RTE_LOG(ERR, CAT,
                            "%u is not a valid "
                            "logical core id.\n",
                            cpu_id);
                    ret = -ENODEV;
                    goto exit;
                }
                ret = pqos_alloc_assoc_get(cpu_id, &cos_id);
                if (ret != PQOS_RETVAL_OK) {
                    RTE_LOG(ERR, CAT,
                            "Failed to read COS "
                            "associated to cpu %u.\n",
                            cpu_id);
                    ret = -EFAULT;
                    goto exit;
                }

                /*
                 * Check if COS assigned to lcore is different
                 * then default one (#0)
                 */
                if (cos_id != 0) {
                    RTE_LOG(ERR, CAT,
                            "cpu %u has already "
                            "associated COS#%u. "
                            "Please reset L3CA.\n",
                            cpu_id, cos_id);
                    ret = -EBUSY;
                    goto exit;
                }
            }
        }
    }
exit:
    return ret;
}

static int check_cdp(void) {
    unsigned i = 0;

    for (i = 0; i < l3cat_config_count; i++) {
        if (l3cat_config[i].cdp == 1 && capability->u.l3ca->cdp_on == 0) {
            if (capability->u.l3ca->cdp == 0) {
                RTE_LOG(INFO, CAT,
                        "CDP requested but not "
                        "supported.\n");
            } else {
                RTE_LOG(INFO, CAT,
                        "CDP requested but not enabled. "
                        "Please enable CDP.\n");
            }
            return -ENOTSUP;
        }
    }

    return 0;
}

static int check_cbm_len_and_contention(void) {
    unsigned i = 0;
    uint64_t mask = 0;
    const uint64_t not_cbm = (UINT64_MAX << (capability->u.l3ca->num_ways));
    const uint64_t cbm_contention_mask = capability->u.l3ca->way_contention;
    int ret = 0;

    for (i = 0; i < l3cat_config_count; i++) {
        if (l3cat_config[i].cdp == 1)
            mask = l3cat_config[i].code_mask | l3cat_config[i].data_mask;
        else
            mask = l3cat_config[i].mask;

        if ((mask & not_cbm) != 0) {
            RTE_LOG(ERR, CAT,
                    "One or more of requested CBM masks not "
                    "supported by system (too long).\n");
            ret = -ENOTSUP;
            break;
        }

        /* Just a warning */
        if ((mask & cbm_contention_mask) != 0) {
            RTE_LOG(WARNING, CAT,
                    "One or more of requested CBM  masks "
                    "overlap CBM contention mask.\n");
            break;
        }
    }

    return ret;
}

static int check_cpus_overlapping(void) {
    unsigned i = 0;
    unsigned j = 0;
    rte_cpuset_t mask;

    CPU_ZERO(&mask);

    for (i = 0; i < l3cat_config_count; i++) {
        for (j = i + 1; j < l3cat_config_count; j++) {
            RTE_CPU_AND(&mask, &l3cat_config[i].cpumask,
                        &l3cat_config[j].cpumask);

            if (CPU_COUNT(&mask) != 0) {
                RTE_LOG(WARNING, CAT,
                        "Requested CPUs sets are "
                        "overlapping.\n");
                return -EINVAL;
            }
        }
    }

    return 0;
}

static int cat_validate(void) {
    int ret = 0;

    ret = check_cpus();
    if (ret != 0) return ret;

    ret = check_cdp();
    if (ret != 0) return ret;

    ret = check_cbm_len_and_contention();
    if (ret != 0) return ret;

    ret = check_cpus_overlapping();
    if (ret != 0) return ret;

    return 0;
}

static int check_and_select_classes(unsigned cos_id_map[][NB_SOCKETS]) {
    unsigned i = 0;
    unsigned j = 0;
    unsigned phy_pkg_id = 0;
    unsigned cos_id = 0;
    unsigned cpu_id = 0;
    unsigned phy_pkg_lcores[NB_SOCKETS][l3cat_config_count];
    const unsigned cos_num = capability->u.l3ca->num_classes;
    unsigned used_cos_table[NB_SOCKETS][cos_num];
    int ret = 0;

    memset(phy_pkg_lcores, 0, sizeof(phy_pkg_lcores));
    memset(used_cos_table, 0, sizeof(used_cos_table));

    /* detect currently used COS */
    for (j = 0; j < cpuinfo->num_cores; j++) {
        cpu_id = cpuinfo->cores[j].lcore;
        ret = pqos_alloc_assoc_get(cpu_id, &cos_id);

        if (ret != PQOS_RETVAL_OK) {
            RTE_LOG(ERR, CAT,
                    "Failed to read COS associated to "
                    "cpu %u on phy_pkg %u.\n",
                    cpu_id, phy_pkg_id);
            ret = -EFAULT;
            goto exit;
        }

        ret = pqos_cpu_get_socketid(cpuinfo, cpu_id, &phy_pkg_id);
        if (ret != PQOS_RETVAL_OK) {
            RTE_LOG(ERR, CAT, "Failed to get socket for cpu %u\n", cpu_id);
            ret = -EFAULT;
            goto exit;
        }

        /* Mark COS as used */
        if (used_cos_table[phy_pkg_id][cos_id] == 0)
            used_cos_table[phy_pkg_id][cos_id]++;
    }

    /* look for avail. COS to fulfill requested config */
    for (i = 0; i < l3cat_config_count; i++) {
        for (j = 0; j < cpuinfo->num_cores; j++) {
            cpu_id = cpuinfo->cores[j].lcore;
            if (CPU_ISSET(cpu_id, &l3cat_config[i].cpumask) == 0) continue;

            ret = pqos_cpu_get_socketid(cpuinfo, cpu_id, &phy_pkg_id);
            if (ret != PQOS_RETVAL_OK) {
                RTE_LOG(ERR, CAT,
                        "Failed to get socket for "
                        "cpu %u\n",
                        cpu_id);
                ret = -EFAULT;
                goto exit;
            }

            /*
             * Check if we already have COS selected
             * to be used for that group on that socket
             */
            if (phy_pkg_lcores[phy_pkg_id][i] != 0) continue;

            phy_pkg_lcores[phy_pkg_id][i]++;

            /* Search for avail. COS to be used on that socket */
            for (cos_id = 0; cos_id < cos_num; cos_id++) {
                if (used_cos_table[phy_pkg_id][cos_id] == 0) {
                    used_cos_table[phy_pkg_id][cos_id]++;
                    cos_id_map[i][phy_pkg_id] = cos_id;
                    break;
                }
            }

            /* If there is no COS available ...*/
            if (cos_id == cos_num) {
                ret = -E2BIG;
                goto exit;
            }
        }
    }

exit:
    if (ret != 0)
        RTE_LOG(ERR, CAT,
                "Not enough available COS to configure "
                "requested configuration.\n");

    return ret;
}

static int configure_cat(unsigned cos_id_map[][NB_SOCKETS]) {
    unsigned phy_pkg_id = 0;
    unsigned cpu_id = 0;
    unsigned cos_id = 0;
    unsigned i = 0;
    unsigned j = 0;
    struct pqos_l3ca l3ca = {0};
    int ret = 0;

    for (i = 0; i < l3cat_config_count; i++) {
        memset(&l3ca, 0, sizeof(l3ca));

        l3ca.cdp = l3cat_config[i].cdp;
        if (l3cat_config[i].cdp == 1) {
            l3ca.u.s.code_mask = l3cat_config[i].code_mask;
            l3ca.u.s.data_mask = l3cat_config[i].data_mask;
        } else
            l3ca.u.ways_mask = l3cat_config[i].mask;

        for (j = 0; j < socket_count; j++) {
            phy_pkg_id = sockets[j];
            if (cos_id_map[i][phy_pkg_id] == 0) continue;

            l3ca.class_id = cos_id_map[i][phy_pkg_id];

            ret = pqos_l3ca_set(phy_pkg_id, 1, &l3ca);
            if (ret != PQOS_RETVAL_OK) {
                RTE_LOG(ERR, CAT,
                        "Failed to set COS %u on "
                        "phy_pkg %u.\n",
                        l3ca.class_id, phy_pkg_id);
                ret = -EFAULT;
                goto exit;
            }
        }
    }

    for (i = 0; i < l3cat_config_count; i++) {
        for (j = 0; j < cpuinfo->num_cores; j++) {
            cpu_id = cpuinfo->cores[j].lcore;
            if (CPU_ISSET(cpu_id, &l3cat_config[i].cpumask) == 0) continue;

            ret = pqos_cpu_get_socketid(cpuinfo, cpu_id, &phy_pkg_id);
            if (ret != PQOS_RETVAL_OK) {
                RTE_LOG(ERR, CAT,
                        "Failed to get socket for "
                        "cpu %u\n",
                        cpu_id);
                ret = -EFAULT;
                goto exit;
            }

            cos_id = cos_id_map[i][phy_pkg_id];
            ret = pqos_alloc_assoc_set(cpu_id, cos_id);

            if (ret != PQOS_RETVAL_OK) {
                RTE_LOG(ERR, CAT,
                        "Failed to associate COS %u to "
                        "cpu %u\n",
                        cos_id, cpu_id);
                ret = -EFAULT;
                goto exit;
            }
        }
    }

exit:
    return ret;
}

static int cat_set(void) {
    int ret = 0;
    unsigned cos_id_map[l3cat_config_count][NB_SOCKETS];

    memset(cos_id_map, 0, sizeof(cos_id_map));

    ret = check_and_select_classes(cos_id_map);
    if (ret != 0) return ret;

    ret = configure_cat(cos_id_map);
    if (ret != 0) return ret;

    return 0;
}

int cat_init() {
    int ret = 0;
    int args_num = 0;
    struct pqos_config cfg = {0};

    if (cap != NULL || cpuinfo != NULL) {
        RTE_LOG(WARNING, CAT, "  CAT module already initialized!\n");
        return -EEXIST;
    }

    /* PQoS Initialization - Check and initialize CAT capability */
    cfg.fd_log = STDOUT_FILENO;
    cfg.verbose = 0;

    ret = pqos_init(&cfg);
    if (ret != PQOS_RETVAL_OK) {
        RTE_LOG(WARNING, CAT, "  Error initializing PQoS library!\n");
        ret = -EFAULT;
        goto err;
    }

    /* Get capability and CPU info pointer */
    ret = pqos_cap_get(&cap, &cpuinfo);
    if (ret != PQOS_RETVAL_OK || cap == NULL || cpuinfo == NULL) {
        RTE_LOG(WARNING, CAT, "  Error retrieving PQoS capabilities!\n");
        ret = -EFAULT;
        goto err;
    }

    /* Get L3CA capabilities */
    ret = pqos_cap_get_type(cap, PQOS_CAP_TYPE_L3CA, &capability);
    if (ret != PQOS_RETVAL_OK || capability == NULL) {
        RTE_LOG(WARNING, CAT,
                "  Error retrieving PQOS_CAP_TYPE_L3CA "
                "capabilities!\n");
        ret = -EFAULT;
        goto err;
    }

    sockets = pqos_cpu_get_sockets(cpuinfo, &socket_count);
    if (sockets == NULL) {
        RTE_LOG(ERR, CAT, "Error retrieving CPU socket information!\n");
        ret = -EFAULT;
        goto err;
    }

    /* Validate cmd line configuration */
    ret = cat_validate();
    if (ret != 0) {
        RTE_LOG(ERR, CAT, "Requested CAT configuration is not valid!\n");
        goto err;
    }

    /* configure system */
    ret = cat_set();
    if (ret != 0) {
        RTE_LOG(ERR, CAT, "Failed to configure CAT!\n");
        goto err;
    }

    ret = atexit(cat_exit);
    if (ret != 0) {
        RTE_LOG(ERR, CAT, "Cannot set exit function\n");
        goto err;
    }

    /* Print CAT configuration */
    print_cat_config();

    return args_num;

err:
    /* deallocate all the resources */
    cat_fini();
    return ret;
}
